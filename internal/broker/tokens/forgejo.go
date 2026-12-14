package tokens

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Limits of the Forgejo adapter.
const (
	// brokerPrefix starts the name of every token the broker creates at Forgejo and Cloudflare.
	brokerPrefix = "symbolon-broker-"
	// forgejoPage is the page size of the token listing.
	forgejoPage = 50
	// forgejoMaxPages caps the pages one Reap lists.
	forgejoMaxPages = 20
	// forgejoMaxScopes is the most scopes a token may carry.
	forgejoMaxScopes = 16
	// forgejoMaxUser and forgejoMaxPassword bound the credentials.
	forgejoMaxUser     = 255
	forgejoMaxPassword = 1024
)

// Forgejo issues tokens of one (bot) user at Forgejo or Gitea, one per issuance, and deletes them after their end
// (Reap). Forgejo tokens have no expiry: the expiry is part of the token's name, which makes the names the ledger
// of Reap. Configuration is checked before every request.
type Forgejo struct {
	// URL is the base URL: https:// (http:// only for a loopback host, for tests), no trailing slash, no query,
	// fragment or userinfo.
	URL string
	// User is the login name of the user whose tokens are created and deleted.
	User string
	// Password is its password: Forgejo requires basic auth to create, list and delete tokens.
	Password string
	// Scopes are the token scopes, e.g. "read:repository", "write:issue": 1…16, each [a-z:-]{1,64}.
	Scopes []string
	// Client is the HTTP client (NewClient).
	Client *http.Client
}

// check validates the configuration.
func (f *Forgejo) check() error {
	if err := checkURL("forgejo url", f.URL, true); err != nil {
		return err
	}
	if !forgejoUser(f.User) {
		return errorf(ErrConfig, "forgejo user must be 1…%d printable ASCII bytes without ':'", forgejoMaxUser)
	}
	if f.Password == "" {
		return errorf(ErrConfig, "forgejo password is empty")
	}
	if len(f.Password) > forgejoMaxPassword {
		return errorf(ErrConfig, "forgejo password exceeds %d bytes", forgejoMaxPassword)
	}
	if err := forgejoScopes(f.Scopes); err != nil {
		return err
	}
	return checkClient(f.Client)
}

// forgejoUser reports whether u is a usable basic-auth user name: 1…255 printable ASCII bytes without ':'.
func forgejoUser(u string) bool {
	if !printable(u, 1, forgejoMaxUser) {
		return false
	}
	return !strings.Contains(u, ":")
}

// forgejoScopes checks the scope list.
func forgejoScopes(scopes []string) error {
	if len(scopes) == 0 {
		return errorf(ErrConfig, "forgejo scopes are empty")
	}
	if len(scopes) > forgejoMaxScopes {
		return errorf(ErrConfig, "more than %d forgejo scopes", forgejoMaxScopes)
	}
	for i, s := range scopes {
		if !only(s, forgejoScopeAB, 64) {
			return errorf(ErrConfig, "forgejo scope %d is not [a-z:-]{1,64}", i)
		}
	}
	return nil
}

// tokensURL is the URL of the user's token collection.
func (f *Forgejo) tokensURL() string {
	return f.URL + "/api/v1/users/" + url.PathEscape(f.User) + "/tokens"
}

// request builds an authenticated request; body is nil or JSON.
func (f *Forgejo) request(ctx context.Context, method, u string, body io.Reader) *http.Request {
	req := newRequest(ctx, method, u, body, "application/json")
	req.SetBasicAuth(f.User, f.Password)
	return req
}

// expiryAfter is the end of a window of ttl from now, rounded up to whole seconds, in Unix seconds.
func expiryAfter(now time.Time, ttl time.Duration) int64 {
	end := now.Add(ttl)
	s := end.Unix()
	if end.Nanosecond() != 0 {
		s++
	}
	return s
}

// brokerName returns the token name for a random suffix (16 lowercase hex digits) and an expiry in Unix seconds.
func brokerName(random string, expiry int64) string {
	return brokerPrefix + random + "-" + strconv.FormatInt(expiry, 10)
}

// newRandom returns 16 lowercase hex digits from crypto/rand.
func newRandom() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (it crashes the program instead)
	return hex.EncodeToString(b[:])
}

// Issue creates a token named brokerName(<random>, now+ttl) with the configured scopes. Value is the token,
// Expires the end encoded in the name and Ref the name. A token whose creation succeeded at Forgejo but whose
// answer is lost or malformed is deleted by the next Reap after its end.
func (f *Forgejo) Issue(ctx context.Context, ttl time.Duration, now time.Time) (Issued, error) {
	if err := checkTTL(ttl); err != nil {
		return Issued{}, err
	}
	if err := f.check(); err != nil {
		return Issued{}, err
	}
	exp := expiryAfter(now, ttl)
	if exp <= 0 {
		return Issued{}, errorf(ErrConfig, "the token's end lies before 1970")
	}
	name := brokerName(newRandom(), exp)
	body, _ := json.Marshal(struct { // strings only: Marshal cannot fail
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}{name, f.Scopes})
	req := f.request(ctx, http.MethodPost, f.tokensURL(), bytes.NewReader(body))
	b, err := call(f.Client, req, http.StatusCreated)
	if err != nil {
		return Issued{}, err
	}
	sha, err := parseForgejoToken(b)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Value: []byte(sha), Expires: time.Unix(exp, 0), Ref: name}, nil
}

// parseForgejoToken returns the token of a creation answer: an object with a positive integer "id" and "sha1" of
// 40 lowercase hex digits (unknown members ignored).
func parseForgejoToken(b []byte) (string, error) {
	m, err := object(b)
	if err != nil {
		return "", err
	}
	if _, err := positiveMember(m, "id"); err != nil {
		return "", err
	}
	sha, err := stringMember(m, "sha1")
	if err != nil {
		return "", err
	}
	if len(sha) != 40 {
		return "", errorf(ErrResponse, "sha1 is not 40 hex digits")
	}
	if !allIn(sha, lowerHex) {
		return "", errorf(ErrResponse, "sha1 is not 40 hex digits")
	}
	return sha, nil
}

// forgejoEntry is one token of a listing.
type forgejoEntry struct {
	id   int64
	name string
}

// parseForgejoList parses one page of the token listing: an array of at most forgejoPage objects, each with a
// positive integer "id" and a string "name" (unknown members ignored).
func parseForgejoList(b []byte) ([]forgejoEntry, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, errorf(ErrResponse, "not a JSON array")
	}
	if len(raw) > forgejoPage {
		return nil, errorf(ErrResponse, "more than %d entries on a page", forgejoPage)
	}
	out := make([]forgejoEntry, 0, len(raw))
	for _, r := range raw {
		m, err := object(r)
		if err != nil {
			return nil, err
		}
		id, err := positiveMember(m, "id")
		if err != nil {
			return nil, err
		}
		name, err := stringMember(m, "name")
		if err != nil {
			return nil, err
		}
		out = append(out, forgejoEntry{id: id, name: name})
	}
	return out, nil
}

// parseBrokerName returns the expiry encoded in a token name: brokerPrefix, 16 lowercase hex digits, "-" and the
// expiry in Unix seconds as a canonical decimal (no sign, no leading zeros, fits int64). ok is false for every
// other name.
func parseBrokerName(name string) (expiry int64, ok bool) {
	return parseNamed(name, brokerPrefix)
}

// parseNamed returns the expiry of a name of prefix, 16 lowercase hex digits, "-" and the expiry in Unix seconds as
// a canonical decimal; ok is false for every other name.
func parseNamed(name, prefix string) (expiry int64, ok bool) {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return 0, false
	}
	if len(rest) < 18 {
		return 0, false
	}
	if !allIn(rest[:16], lowerHex) {
		return 0, false
	}
	if rest[16] != '-' {
		return 0, false
	}
	return canonicalDecimal(rest[17:])
}

// canonicalDecimal parses a non-negative decimal without sign and leading zeros that fits int64. A failed
// ParseInt returns 0 or ±MaxInt64, which never formats back to s, so the formatting check covers it.
func canonicalDecimal(s string) (int64, bool) {
	n, _ := strconv.ParseInt(s, 10, 64)
	if n < 0 {
		return 0, false
	}
	if strconv.FormatInt(n, 10) != s {
		return 0, false
	}
	return n, true
}

// Reap deletes the user's broker tokens whose end (in their name, parseBrokerName) lies before now and returns
// how many it deleted. It lists up to forgejoMaxPages pages of forgejoPage tokens first and then deletes; a token
// that is already gone (404) is not counted. Names outside the grammar are never touched. The first failure ends
// the run (the next Reap picks up what is left).
func (f *Forgejo) Reap(ctx context.Context, now time.Time) (deleted int, err error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	expired, err := f.expired(ctx, now)
	if err != nil {
		return 0, err
	}
	for _, id := range expired {
		gone, err := f.delete(ctx, id)
		if err != nil {
			return deleted, err
		}
		if gone {
			deleted++
		}
	}
	return deleted, nil
}

// expired lists the ids of the user's broker tokens that ended before now.
func (f *Forgejo) expired(ctx context.Context, now time.Time) ([]int64, error) {
	var ids []int64
	for page := 1; page <= forgejoMaxPages; page++ {
		entries, err := f.list(ctx, page)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if endedBefore(e.name, now) {
				ids = append(ids, e.id)
			}
		}
		if len(entries) < forgejoPage {
			break
		}
	}
	return ids, nil
}

// endedBefore reports whether name is a broker token name whose end lies before now.
func endedBefore(name string, now time.Time) bool {
	return namedEndedBefore(name, brokerPrefix, now)
}

// namedEndedBefore reports whether name is a name of prefix (parseNamed) whose end lies before now.
func namedEndedBefore(name, prefix string, now time.Time) bool {
	exp, ok := parseNamed(name, prefix)
	if !ok {
		return false
	}
	return time.Unix(exp, 0).Before(now)
}

// list fetches one page of the user's tokens.
func (f *Forgejo) list(ctx context.Context, page int) ([]forgejoEntry, error) {
	u := f.tokensURL() + "?limit=" + strconv.Itoa(forgejoPage) + "&page=" + strconv.Itoa(page)
	req := f.request(ctx, http.MethodGet, u, nil)
	b, err := call(f.Client, req, http.StatusOK)
	if err != nil {
		return nil, err
	}
	return parseForgejoList(b)
}

// delete deletes the token id; gone reports a 204, a 404 (already deleted) is no error and not gone.
func (f *Forgejo) delete(ctx context.Context, id int64) (gone bool, err error) {
	req := f.request(ctx, http.MethodDelete, f.tokensURL()+"/"+strconv.FormatInt(id, 10), nil)
	resp, err := send(f.Client, req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, errorf(ErrUpstream, "DELETE %s: status %d", req.URL.Host, resp.StatusCode)
	}
}
