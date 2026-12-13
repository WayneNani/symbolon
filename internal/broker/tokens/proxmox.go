package tokens

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Limits of the Proxmox VE adapter.
const (
	// proxmoxPrefix starts the id of every API token the broker creates at Proxmox VE (the id grammar of PVE is
	// [A-Za-z][A-Za-z0-9.\-_]+).
	proxmoxPrefix = "sb-"
	// proxmoxMaxUser is the longest user id (PVE allows 64 bytes).
	proxmoxMaxUser = 64
	// proxmoxMaxPassword bounds the password.
	proxmoxMaxPassword = 1024
	// proxmoxMaxTicket and proxmoxMaxCSRF bound the ticket and the CSRF prevention token of a login.
	proxmoxMaxTicket = 4096
	proxmoxMaxCSRF   = 1024
	// proxmoxMaxTokens caps the tokens of one listing.
	proxmoxMaxTokens = 1000
	// proxmoxComment is the comment of every token the broker creates.
	proxmoxComment = "symbolon-broker"
	// formType is the media type of a form body.
	formType = "application/x-www-form-urlencoded"
)

// Proxmox issues API tokens of one (bot) user at Proxmox VE, one per issuance, and deletes them after their end
// (Reap). It logs in with the user's password (a ticket), creates the token with privilege separation off (the
// token has exactly the ACLs of the user, which is the restriction: a user of its own with only the roles and paths
// agents need) and an expiry that PVE enforces itself. The expiry is also part of the token id, which makes the ids
// the ledger of Reap. Configuration is checked before every request.
type Proxmox struct {
	// URL is the base URL, e.g. https://pve.example.internal:8006: https:// (http:// only for a loopback host, for
	// tests), no trailing slash, no query, fragment or userinfo.
	URL string
	// User is the user id name@realm (ValidProxmoxUser), e.g. agent-bot@pve; the user must not need a second factor.
	User string
	// Password is its password.
	Password string
	// Client is the HTTP client (NewClient).
	Client *http.Client
}

// ValidProxmoxUser reports whether u is a user id of PVE that the adapter accepts: at most 64 bytes, a name of
// visible ASCII without ':', '/', '!', '=' and '@', then "@" and a realm of [A-Za-z][A-Za-z0-9.\-_]+.
func ValidProxmoxUser(u string) bool {
	if len(u) > proxmoxMaxUser {
		return false
	}
	name, realm, _ := strings.Cut(u, "@") // without "@" the realm is empty and refused
	if !visible(name, proxmoxMaxUser) {
		return false
	}
	if strings.ContainsAny(name, ":/!=") {
		return false
	}
	return proxmoxRealm(realm)
}

// proxmoxRealm reports whether r matches [A-Za-z][A-Za-z0-9.\-_]+.
func proxmoxRealm(r string) bool {
	if len(r) < 2 {
		return false
	}
	if !allIn(r[:1], letters) {
		return false
	}
	return allIn(r[1:], letters+digits+".-_")
}

// check validates the configuration.
func (p *Proxmox) check() error {
	if err := checkURL("proxmox url", p.URL, true); err != nil {
		return err
	}
	if !ValidProxmoxUser(p.User) {
		return errorf(ErrConfig, "proxmox user must be name@realm of at most %d bytes", proxmoxMaxUser)
	}
	if p.Password == "" {
		return errorf(ErrConfig, "proxmox password is empty")
	}
	if len(p.Password) > proxmoxMaxPassword {
		return errorf(ErrConfig, "proxmox password exceeds %d bytes", proxmoxMaxPassword)
	}
	return checkClient(p.Client)
}

// tokensURL is the URL of the user's token collection.
func (p *Proxmox) tokensURL() string {
	return p.URL + "/api2/json/access/users/" + url.PathEscape(p.User) + "/token"
}

// proxmoxSession is a login: the ticket (sent as the cookie PVEAuthCookie) and the CSRF prevention token that
// every writing request needs.
type proxmoxSession struct {
	ticket string
	csrf   string
}

// login obtains a ticket with the user's password.
func (p *Proxmox) login(ctx context.Context) (proxmoxSession, error) {
	form := url.Values{"username": {p.User}, "password": {p.Password}}
	req := newRequest(ctx, http.MethodPost, p.URL+"/api2/json/access/ticket", strings.NewReader(form.Encode()),
		formType)
	b, err := call(p.Client, req, http.StatusOK)
	if err != nil {
		return proxmoxSession{}, err
	}
	return parseProxmoxTicket(b)
}

// request builds a request of the session; body is nil or a form.
func (s proxmoxSession) request(ctx context.Context, method, u string, body io.Reader) *http.Request {
	req := newRequest(ctx, method, u, body, formType)
	req.Header.Set("Cookie", "PVEAuthCookie="+s.ticket)
	req.Header.Set("CSRFPreventionToken", s.csrf)
	return req
}

// proxmoxTokenID returns the token id for a random suffix (16 lowercase hex digits) and an expiry in Unix seconds.
func proxmoxTokenID(random string, expiry int64) string {
	return proxmoxPrefix + random + "-" + strconv.FormatInt(expiry, 10)
}

// Issue logs in and creates a token with the id proxmoxTokenID(<random>, now+ttl), privilege separation off and
// that expiry. Value is the whole Authorization header value "PVEAPIToken=<user>!<id>=<secret>", Expires the end
// and Ref the full token id "<user>!<id>". A token whose creation succeeded but whose answer is lost or malformed
// is deleted by a later Reap after its end (and has ended at PVE anyway).
func (p *Proxmox) Issue(ctx context.Context, ttl time.Duration, now time.Time) (Issued, error) {
	if err := checkTTL(ttl); err != nil {
		return Issued{}, err
	}
	if err := p.check(); err != nil {
		return Issued{}, err
	}
	exp := expiryAfter(now, ttl)
	if exp <= 0 {
		return Issued{}, errorf(ErrConfig, "the token's end lies before 1970")
	}
	s, err := p.login(ctx)
	if err != nil {
		return Issued{}, err
	}
	id := proxmoxTokenID(newRandom(), exp)
	form := url.Values{"expire": {strconv.FormatInt(exp, 10)}, "privsep": {"0"}, "comment": {proxmoxComment}}
	req := s.request(ctx, http.MethodPost, p.tokensURL()+"/"+id, strings.NewReader(form.Encode()))
	b, err := call(p.Client, req, http.StatusOK)
	if err != nil {
		return Issued{}, err
	}
	full := p.User + "!" + id
	secret, err := parseProxmoxToken(b, full)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Value: []byte("PVEAPIToken=" + full + "=" + secret), Expires: time.Unix(exp, 0), Ref: full}, nil
}

// proxmoxData returns the member "data" of a PVE answer as an object.
func proxmoxData(b []byte) (map[string]json.RawMessage, error) {
	m, err := object(b)
	if err != nil {
		return nil, err
	}
	return objectMember(m, "data")
}

// parseProxmoxTicket returns the session of a login answer {"data": {"ticket", "CSRFPreventionToken", …}}: the
// ticket starts with "PVE:" and is at most 4096 visible ASCII bytes without ';', ',', '"' and '\', the CSRF token
// at most 1024 visible ASCII bytes. An answer with "NeedTFA" (a user with a second factor gets a half ticket) is
// refused.
func parseProxmoxTicket(b []byte) (proxmoxSession, error) {
	d, err := proxmoxData(b)
	if err != nil {
		return proxmoxSession{}, err
	}
	if _, tfa := d["NeedTFA"]; tfa {
		return proxmoxSession{}, errorf(ErrResponse, "the user needs a second factor")
	}
	ticket, err := stringMember(d, "ticket")
	if err != nil {
		return proxmoxSession{}, err
	}
	if !cookieValue(ticket, proxmoxMaxTicket) {
		return proxmoxSession{}, errorf(ErrResponse, "ticket is not a PVE ticket")
	}
	if !strings.HasPrefix(ticket, "PVE:") {
		return proxmoxSession{}, errorf(ErrResponse, "ticket is not a PVE ticket")
	}
	csrf, err := stringMember(d, "CSRFPreventionToken")
	if err != nil {
		return proxmoxSession{}, err
	}
	if !visible(csrf, proxmoxMaxCSRF) {
		return proxmoxSession{}, errorf(ErrResponse, "CSRFPreventionToken is not 1…%d visible ASCII bytes",
			proxmoxMaxCSRF)
	}
	return proxmoxSession{ticket: ticket, csrf: csrf}, nil
}

// cookieValue reports whether s is 1…limit visible ASCII bytes without the separators ';', ',', '"' and '\'.
func cookieValue(s string, limit int) bool {
	if !visible(s, limit) {
		return false
	}
	return !strings.ContainsAny(s, `;,"\`)
}

// parseProxmoxToken returns the secret of a creation answer {"data": {"full-tokenid", "value", …}}: the full token
// id must be full and the value a UUID (8-4-4-4-12 hex digits).
func parseProxmoxToken(b []byte, full string) (string, error) {
	d, err := proxmoxData(b)
	if err != nil {
		return "", err
	}
	id, err := stringMember(d, "full-tokenid")
	if err != nil {
		return "", err
	}
	if id != full {
		return "", errorf(ErrResponse, "full-tokenid is not the token created")
	}
	v, err := stringMember(d, "value")
	if err != nil {
		return "", err
	}
	if !uuid(v) {
		return "", errorf(ErrResponse, "value is not a UUID")
	}
	return v, nil
}

// uuid reports whether s has the form 8-4-4-4-12 of hex digits.
func uuid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range []byte(s) {
		if !uuidByte(i, c) {
			return false
		}
	}
	return true
}

// uuidByte reports whether c fits position i of a UUID: '-' at 8, 13, 18 and 23, a hex digit elsewhere.
func uuidByte(i int, c byte) bool {
	switch i {
	case 8, 13, 18, 23:
		return c == '-'
	default:
		return strings.IndexByte(anyHex, c) >= 0
	}
}

// parseProxmoxList returns the token ids of a listing {"data": [{"tokenid", …}, …]} of at most proxmoxMaxTokens
// tokens (unknown members ignored).
func parseProxmoxList(b []byte) ([]string, error) {
	m, err := object(b)
	if err != nil {
		return nil, err
	}
	list, err := arrayMember(m, "data", proxmoxMaxTokens)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(list))
	for _, raw := range list {
		e, err := object(raw)
		if err != nil {
			return nil, err
		}
		id, err := stringMember(e, "tokenid")
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// Reap logs in and deletes the user's broker tokens whose end (in their id, proxmoxPrefix and the grammar of
// parseNamed) lies before now; it returns how many it deleted. It lists first and then deletes; ids outside the
// grammar are never touched. The first failure ends the run (the next Reap picks up what is left).
func (p *Proxmox) Reap(ctx context.Context, now time.Time) (deleted int, err error) {
	if err := p.check(); err != nil {
		return 0, err
	}
	s, err := p.login(ctx)
	if err != nil {
		return 0, err
	}
	b, err := call(p.Client, s.request(ctx, http.MethodGet, p.tokensURL(), nil), http.StatusOK)
	if err != nil {
		return 0, err
	}
	ids, err := parseProxmoxList(b)
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if !namedEndedBefore(id, proxmoxPrefix, now) {
			continue
		}
		req := s.request(ctx, http.MethodDelete, p.tokensURL()+"/"+id, nil)
		if _, err := call(p.Client, req, http.StatusOK); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}
