package tokens

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Limits of the Cloudflare adapter.
const (
	// CloudflareAPI is the default API base.
	CloudflareAPI = "https://api.cloudflare.com/client/v4"
	// cloudflareMaxPolicies, cloudflareMaxGroups and cloudflareMaxResources bound the policies of a token.
	cloudflareMaxPolicies  = 16
	cloudflareMaxGroups    = 64
	cloudflareMaxResources = 64
	// cloudflareMaxIPs bounds the request_ip condition.
	cloudflareMaxIPs = 32
	// cloudflareMaxToken bounds the parent token and a minted token; a minted token has at least
	// cloudflareMinToken bytes.
	cloudflareMaxToken = 1024
	cloudflareMinToken = 16
	// cloudflarePage is the page size of the token listing, cloudflareMaxPages the most pages one Reap lists.
	cloudflarePage     = 50
	cloudflareMaxPages = 20
	// cloudflareNotBefore back-dates a token's not_before (clock skew at Cloudflare).
	cloudflareNotBefore = 60 * time.Second
	// Resource keys: an account and a zone, each followed by 32 lowercase hex digits.
	cloudflareAccount = "com.cloudflare.api.account."
	cloudflareZone    = "com.cloudflare.api.account.zone."
)

// CloudflarePolicy is one policy of a Cloudflare API token as the API takes it: effect "allow", 1…64 permission
// groups by id and 1…64 resources, each an account or a zone by id with the value "*" (CheckCloudflarePolicies).
type CloudflarePolicy struct {
	Effect           string            `json:"effect"`
	PermissionGroups []CloudflareGroup `json:"permission_groups"`
	Resources        map[string]string `json:"resources"`
}

// CloudflareGroup names a permission group by its id (32 lowercase hex digits).
type CloudflareGroup struct {
	ID string `json:"id"`
}

// Cloudflare issues API tokens with a parent token that may create tokens ("API Tokens Write"), one per issuance,
// with the configured policies, an expires_on that Cloudflare enforces and a name that carries the end; Reap
// deletes them after their end. Account tokens (AccountID set) or user tokens.
type Cloudflare struct {
	// API is the API base (CloudflareAPI): https (http only for a loopback host, for tests), no trailing slash,
	// no query, fragment or userinfo.
	API string
	// Token is the parent token (1…1024 visible ASCII bytes).
	Token string
	// AccountID selects account tokens of that account (32 lowercase hex digits); empty: user tokens.
	AccountID string
	// Policies are the policies of every token (CheckCloudflarePolicies).
	Policies []CloudflarePolicy
	// RequestIPs optionally restricts the tokens to client addresses: 0…32 CIDR blocks (CheckRequestIPs).
	RequestIPs []string
	// Client is the HTTP client (NewClient).
	Client *http.Client
}

// CloudflareID reports whether s is a Cloudflare id: 32 lowercase hex digits.
func CloudflareID(s string) bool {
	if len(s) != 32 {
		return false
	}
	return allIn(s, lowerHex)
}

// CheckCloudflarePolicies returns why policies are not acceptable, or nil: 1…16 policies of effect "allow", each
// with 1…64 permission groups (ids of CloudflareID) and 1…64 resources, each the key of an account
// ("com.cloudflare.api.account.<id>") or a zone ("com.cloudflare.api.account.zone.<id>") with the value "*". No
// wildcard over accounts or zones exists in this grammar; nested resources are not accepted.
func CheckCloudflarePolicies(ps []CloudflarePolicy) error {
	if len(ps) == 0 {
		return fmt.Errorf("no policies")
	}
	if len(ps) > cloudflareMaxPolicies {
		return fmt.Errorf("more than %d policies", cloudflareMaxPolicies)
	}
	for i, p := range ps {
		if err := checkCloudflarePolicy(p); err != nil {
			return fmt.Errorf("policy %d: %w", i, err)
		}
	}
	return nil
}

// checkCloudflarePolicy checks one policy.
func checkCloudflarePolicy(p CloudflarePolicy) error {
	if p.Effect != "allow" {
		return fmt.Errorf("effect %q", p.Effect)
	}
	if len(p.PermissionGroups) == 0 {
		return fmt.Errorf("no permission groups")
	}
	if len(p.PermissionGroups) > cloudflareMaxGroups {
		return fmt.Errorf("more than %d permission groups", cloudflareMaxGroups)
	}
	for _, g := range p.PermissionGroups {
		if !CloudflareID(g.ID) {
			return fmt.Errorf("permission group %q", g.ID)
		}
	}
	if len(p.Resources) == 0 {
		return fmt.Errorf("no resources")
	}
	if len(p.Resources) > cloudflareMaxResources {
		return fmt.Errorf("more than %d resources", cloudflareMaxResources)
	}
	for k, v := range p.Resources {
		if !cloudflareResource(k) {
			return fmt.Errorf("resource %q", k)
		}
		if v != "*" {
			return fmt.Errorf("resource %s: value %q", k, v)
		}
	}
	return nil
}

// cloudflareResource reports whether k is the key of one account or one zone.
func cloudflareResource(k string) bool {
	if id, ok := strings.CutPrefix(k, cloudflareZone); ok {
		return CloudflareID(id)
	}
	id, ok := strings.CutPrefix(k, cloudflareAccount)
	if !ok {
		return false
	}
	return CloudflareID(id)
}

// CheckRequestIPs returns why ips are not acceptable, or nil: 0…32 CIDR blocks in canonical form (the address is
// the block's first, e.g. 192.0.2.0/24, 2001:db8::/32).
func CheckRequestIPs(ips []string) error {
	if len(ips) > cloudflareMaxIPs {
		return fmt.Errorf("more than %d request ips", cloudflareMaxIPs)
	}
	for _, s := range ips {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("request ip %q", s)
		}
		if p.Masked().String() != s {
			return fmt.Errorf("request ip %q is not canonical", s)
		}
	}
	return nil
}

// check validates the configuration.
func (c *Cloudflare) check() error {
	if err := checkURL("cloudflare api", c.API, true); err != nil {
		return err
	}
	if !visible(c.Token, cloudflareMaxToken) {
		return errorf(ErrConfig, "cloudflare token must be 1…%d visible ASCII bytes", cloudflareMaxToken)
	}
	if c.AccountID != "" {
		if !CloudflareID(c.AccountID) {
			return errorf(ErrConfig, "cloudflare account id must be 32 lowercase hex digits")
		}
	}
	if err := CheckCloudflarePolicies(c.Policies); err != nil {
		return errorf(ErrConfig, "cloudflare policies: %v", err)
	}
	if err := CheckRequestIPs(c.RequestIPs); err != nil {
		return errorf(ErrConfig, "cloudflare request ips: %v", err)
	}
	return checkClient(c.Client)
}

// tokensURL is the URL of the token collection: the account's or the user's.
func (c *Cloudflare) tokensURL() string {
	if c.AccountID != "" {
		return c.API + "/accounts/" + c.AccountID + "/tokens"
	}
	return c.API + "/user/tokens"
}

// request builds a request authenticated with the parent token; body is nil or JSON.
func (c *Cloudflare) request(ctx context.Context, method, u string, body []byte) *http.Request {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := newRequest(ctx, method, u, r, "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	return req
}

// cloudflareCreate is the body of a token creation.
type cloudflareCreate struct {
	Name      string             `json:"name"`
	Policies  []CloudflarePolicy `json:"policies"`
	NotBefore string             `json:"not_before"`
	ExpiresOn string             `json:"expires_on"`
	Condition *cloudflareCond    `json:"condition,omitempty"`
}

type cloudflareCond struct {
	RequestIP cloudflareIPs `json:"request_ip"`
}

type cloudflareIPs struct {
	In []string `json:"in"`
}

// Issue creates a token named brokerName(<random>, now+ttl) with the policies, not_before now − 60 s, expires_on
// at the end and the request_ip condition. Value is the token, Expires the end and Ref "<name>/<id>". A token whose
// creation succeeded but whose answer is lost or malformed is deleted by the next Reap after its end (and has
// ended at Cloudflare anyway).
func (c *Cloudflare) Issue(ctx context.Context, ttl time.Duration, now time.Time) (Issued, error) {
	if err := checkTTL(ttl); err != nil {
		return Issued{}, err
	}
	if err := c.check(); err != nil {
		return Issued{}, err
	}
	exp := expiryAfter(now, ttl)
	if exp <= 0 {
		return Issued{}, errorf(ErrConfig, "the token's end lies before 1970")
	}
	end := time.Unix(exp, 0).UTC()
	name := brokerName(newRandom(), exp)
	create := cloudflareCreate{Name: name, Policies: c.Policies,
		NotBefore: now.Add(-cloudflareNotBefore).UTC().Format(time.RFC3339), ExpiresOn: end.Format(time.RFC3339)}
	if len(c.RequestIPs) != 0 {
		create.Condition = &cloudflareCond{RequestIP: cloudflareIPs{In: c.RequestIPs}}
	}
	body, _ := json.Marshal(create) // strings, slices and string maps only: Marshal cannot fail
	b, err := call(c.Client, c.request(ctx, http.MethodPost, c.tokensURL(), body), http.StatusOK)
	if err != nil {
		return Issued{}, err
	}
	value, id, err := parseCloudflareToken(b, name, end)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Value: []byte(value), Expires: end, Ref: name + "/" + id}, nil
}

// cloudflareResult returns the member "result" of an answer whose "success" is true.
func cloudflareResult(b []byte) (json.RawMessage, error) {
	m, err := object(b)
	if err != nil {
		return nil, err
	}
	if string(m["success"]) != "true" {
		return nil, errorf(ErrResponse, "success is not true")
	}
	r, ok := m["result"]
	if !ok {
		return nil, errorf(ErrResponse, "member %q missing", "result")
	}
	return r, nil
}

// parseCloudflareToken returns the value and the id of a creation answer {"success": true, "result": {"id", "name",
// "value", "expires_on", …}}: the id of CloudflareID, the name requested, expires_on (RFC 3339) equal to end and a
// value of cloudflareMinToken…cloudflareMaxToken bytes of the bearer-token alphabet (RFC 6750 b64token).
func parseCloudflareToken(b []byte, name string, end time.Time) (value, id string, err error) {
	raw, err := cloudflareResult(b)
	if err != nil {
		return "", "", err
	}
	r, err := object(raw)
	if err != nil {
		return "", "", err
	}
	if id, err = cloudflareEntry(r); err != nil {
		return "", "", err
	}
	if n, _ := stringMember(r, "name"); n != name {
		return "", "", errorf(ErrResponse, "name is not the token created")
	}
	on, err := stringMember(r, "expires_on")
	if err != nil {
		return "", "", err
	}
	t, err := time.Parse(time.RFC3339, on)
	if err != nil {
		return "", "", errorf(ErrResponse, "expires_on is not RFC 3339")
	}
	if !t.Equal(end) {
		return "", "", errorf(ErrResponse, "expires_on is not the end requested")
	}
	if value, err = stringMember(r, "value"); err != nil {
		return "", "", err
	}
	if !b64token(value) {
		return "", "", errorf(ErrResponse, "value is not a bearer token of %d…%d bytes", cloudflareMinToken,
			cloudflareMaxToken)
	}
	return value, id, nil
}

// b64token reports whether s is cloudflareMinToken…cloudflareMaxToken bytes of the b64token alphabet with optional
// trailing '=' (RFC 6750 §2.1).
func b64token(s string) bool {
	if len(s) < cloudflareMinToken {
		return false
	}
	if len(s) > cloudflareMaxToken {
		return false
	}
	return allIn(strings.TrimRight(s, "="), b64tokenAB)
}

// cloudflareEntry returns the id of a token object: a string of CloudflareID.
func cloudflareEntry(r map[string]json.RawMessage) (string, error) {
	id, err := stringMember(r, "id")
	if err != nil {
		return "", err
	}
	if !CloudflareID(id) {
		return "", errorf(ErrResponse, "id is not 32 hex digits")
	}
	return id, nil
}

// cloudflareToken is one token of a listing.
type cloudflareToken struct {
	id   string
	name string
}

// parseCloudflareList parses one page of the token listing {"success": true, "result": [{"id", "name", …}, …]} of
// at most cloudflarePage tokens (unknown members ignored).
func parseCloudflareList(b []byte) ([]cloudflareToken, error) {
	raw, err := cloudflareResult(b)
	if err != nil {
		return nil, err
	}
	list, err := arrayMember(map[string]json.RawMessage{"result": raw}, "result", cloudflarePage)
	if err != nil {
		return nil, err
	}
	out := make([]cloudflareToken, 0, len(list))
	for _, e := range list {
		r, err := object(e)
		if err != nil {
			return nil, err
		}
		id, err := cloudflareEntry(r)
		if err != nil {
			return nil, err
		}
		name, err := stringMember(r, "name")
		if err != nil {
			return nil, err
		}
		out = append(out, cloudflareToken{id: id, name: name})
	}
	return out, nil
}

// Reap deletes the broker tokens of the collection whose end (in their name, parseBrokerName) lies before now and
// returns how many it deleted. It lists up to cloudflareMaxPages pages first and then deletes; a token that is
// already gone (404) is not counted. Names outside the grammar (the parent token among them) are never touched.
// The first failure ends the run.
func (c *Cloudflare) Reap(ctx context.Context, now time.Time) (deleted int, err error) {
	if err := c.check(); err != nil {
		return 0, err
	}
	var ids []string
	for page := 1; page <= cloudflareMaxPages; page++ {
		u := c.tokensURL() + "?page=" + strconv.Itoa(page) + "&per_page=" + strconv.Itoa(cloudflarePage)
		b, err := call(c.Client, c.request(ctx, http.MethodGet, u, nil), http.StatusOK)
		if err != nil {
			return 0, err
		}
		list, err := parseCloudflareList(b)
		if err != nil {
			return 0, err
		}
		for _, t := range list {
			if endedBefore(t.name, now) {
				ids = append(ids, t.id)
			}
		}
		if len(list) < cloudflarePage {
			break
		}
	}
	for _, id := range ids {
		gone, err := c.delete(ctx, id)
		if err != nil {
			return deleted, err
		}
		if gone {
			deleted++
		}
	}
	return deleted, nil
}

// delete deletes the token id; gone reports a 200, a 404 (already deleted) is no error and not gone.
func (c *Cloudflare) delete(ctx context.Context, id string) (gone bool, err error) {
	req := c.request(ctx, http.MethodDelete, c.tokensURL()+"/"+id, nil)
	resp, err := send(c.Client, req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, errorf(ErrUpstream, "DELETE %s: status %d", req.URL.Host, resp.StatusCode)
	}
}
