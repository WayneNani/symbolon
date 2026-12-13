package tokens

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Limits of the OAuth 2.0 adapter.
const (
	oauthMaxClientID = 256
	oauthMaxSecret   = 1024
	oauthMaxScopes   = 32
	oauthMaxScope    = 128
	oauthMaxAudience = 256
	oauthMaxToken    = 8192
	oauthMaxRefresh  = 4096
)

// OAuth2 obtains access tokens with the client credentials grant (RFC 6749 §4.4), e.g. from the service clients of
// Keycloak, Authentik or Authelia, or, with RefreshToken, with the refresh token grant (RFC 6749 §6), e.g. from
// Home Assistant. A client with a secret authenticates with client_secret_basic (RFC 6749 §2.3.1); a public client
// (refresh token grant only) sends its client_id in the body.
type OAuth2 struct {
	// TokenURL is the token endpoint: https (http only for a loopback host, for tests), no fragment or userinfo.
	TokenURL string
	// ClientID is the client's id: 1…256 printable ASCII bytes.
	ClientID string
	// ClientSecret is the client's secret: 1…1024 bytes; empty for a public client (refresh token grant only).
	ClientSecret string
	// RefreshToken selects the refresh token grant with this token (1…4096 visible ASCII bytes); empty: the client
	// credentials grant.
	RefreshToken string
	// Scopes are the requested scopes: 0…32, each 1…128 scope-token characters (RFC 6749 §3.3).
	Scopes []string
	// Audience is the optional "audience" parameter some providers need: 0…256 printable ASCII bytes.
	Audience string
	// Client is the HTTP client (NewClient).
	Client *http.Client
}

// check validates the configuration.
func (o *OAuth2) check() error {
	if err := checkURL("oauth2 token url", o.TokenURL, false); err != nil {
		return err
	}
	if !printable(o.ClientID, 1, oauthMaxClientID) {
		return errorf(ErrConfig, "oauth2 client id must be 1…%d printable ASCII bytes", oauthMaxClientID)
	}
	if o.RefreshToken == "" {
		if o.ClientSecret == "" {
			return errorf(ErrConfig, "oauth2 client secret is empty (the client credentials grant needs one)")
		}
	} else if !visible(o.RefreshToken, oauthMaxRefresh) {
		return errorf(ErrConfig, "oauth2 refresh token must be 1…%d visible ASCII bytes", oauthMaxRefresh)
	}
	if len(o.ClientSecret) > oauthMaxSecret {
		return errorf(ErrConfig, "oauth2 client secret exceeds %d bytes", oauthMaxSecret)
	}
	if err := checkScopes(o.Scopes); err != nil {
		return err
	}
	if !printable(o.Audience, 0, oauthMaxAudience) {
		return errorf(ErrConfig, "oauth2 audience must be 0…%d printable ASCII bytes", oauthMaxAudience)
	}
	return checkClient(o.Client)
}

// checkScopes checks the requested scopes.
func checkScopes(scopes []string) error {
	if len(scopes) > oauthMaxScopes {
		return errorf(ErrConfig, "more than %d oauth2 scopes", oauthMaxScopes)
	}
	for i, s := range scopes {
		if !scopeToken(s) {
			return errorf(ErrConfig, "oauth2 scope %d is not 1…%d scope-token characters", i, oauthMaxScope)
		}
	}
	return nil
}

// scopeToken reports whether s is 1…128 bytes of %x21 / %x23-5B / %x5D-7E (RFC 6749 §3.3).
func scopeToken(s string) bool {
	if !visible(s, oauthMaxScope) {
		return false
	}
	return !strings.ContainsAny(s, `"\`)
}

// form is the request body of the grant: grant_type, the refresh token, client_id for a public client, scope and
// audience.
func (o *OAuth2) form() string {
	v := url.Values{"grant_type": {"client_credentials"}}
	if o.RefreshToken != "" {
		v = url.Values{"grant_type": {"refresh_token"}, "refresh_token": {o.RefreshToken}}
	}
	if o.ClientSecret == "" {
		v.Set("client_id", o.ClientID)
	}
	if len(o.Scopes) != 0 {
		v.Set("scope", strings.Join(o.Scopes, " "))
	}
	if o.Audience != "" {
		v.Set("audience", o.Audience)
	}
	return v.Encode()
}

// Issue requests an access token. Expires is the earlier of now+expires_in and now+ttl; the token itself stays
// valid at the provider until its own expiry (the proxy stops using it at the end of the broker's window). Ref is
// "client/<ClientID>". With the refresh token grant, Rotated reports an answer with another refresh token: the
// broker cannot store it (it does not write to the vault), so it is dropped unread and the configured token is used
// again next time, which a provider with refresh token rotation and reuse detection refuses.
func (o *OAuth2) Issue(ctx context.Context, ttl time.Duration, now time.Time) (Issued, error) {
	if err := checkTTL(ttl); err != nil {
		return Issued{}, err
	}
	if err := o.check(); err != nil {
		return Issued{}, err
	}
	req := newRequest(ctx, http.MethodPost, o.TokenURL, strings.NewReader(o.form()), "application/x-www-form-urlencoded")
	if o.ClientSecret != "" {
		// client_secret_basic: id and secret are form-urlencoded before they become the basic-auth pair.
		req.SetBasicAuth(url.QueryEscape(o.ClientID), url.QueryEscape(o.ClientSecret))
	}
	b, err := call(o.Client, req, http.StatusOK)
	if err != nil {
		return Issued{}, err
	}
	a, err := parseOAuth2Token(b, o.RefreshToken)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Value: []byte(a.token), Expires: now.Add(window(a.expiresIn, ttl)), Ref: "client/" + o.ClientID,
		Rotated: a.rotated}, nil
}

// oauth2Answer is a token answer: the access token, its lifetime in seconds and whether the answer carries a refresh
// token other than the one sent.
type oauth2Answer struct {
	token     string
	expiresIn int64
	rotated   bool
}

// window is the shorter of expiresIn seconds and ttl (without overflow for a huge expiresIn).
func window(expiresIn int64, ttl time.Duration) time.Duration {
	if expiresIn > int64(ttl/time.Second) {
		return ttl
	}
	return time.Duration(expiresIn) * time.Second
}

// parseOAuth2Token parses a token answer (RFC 6749 §5.1): "access_token" (1…8192 visible ASCII bytes),
// "token_type" "Bearer" in any case and a positive integer "expires_in" (required: a token without expiry is
// refused); unknown members are ignored. For a refresh token grant (refresh is the token sent) a "refresh_token"
// member must be a string and sets rotated when it differs from refresh; its value goes nowhere.
func parseOAuth2Token(b []byte, refresh string) (oauth2Answer, error) {
	m, err := object(b)
	if err != nil {
		return oauth2Answer{}, err
	}
	token, err := stringMember(m, "access_token")
	if err != nil {
		return oauth2Answer{}, err
	}
	if !visible(token, oauthMaxToken) {
		return oauth2Answer{}, errorf(ErrResponse, "access_token is not 1…%d visible ASCII bytes", oauthMaxToken)
	}
	typ, err := stringMember(m, "token_type")
	if err != nil {
		return oauth2Answer{}, err
	}
	if !strings.EqualFold(typ, "bearer") {
		return oauth2Answer{}, errorf(ErrResponse, "token_type is not bearer")
	}
	n, err := positiveMember(m, "expires_in")
	if err != nil {
		return oauth2Answer{}, err
	}
	rotated, err := rotation(m, refresh)
	if err != nil {
		return oauth2Answer{}, err
	}
	return oauth2Answer{token: token, expiresIn: n, rotated: rotated}, nil
}

// rotation reports whether the answer m of a refresh token grant (refresh is the token sent; empty: another grant,
// never rotated) carries another refresh token.
func rotation(m map[string]json.RawMessage, refresh string) (bool, error) {
	if refresh == "" {
		return false, nil
	}
	if _, ok := m["refresh_token"]; !ok {
		return false, nil
	}
	r, err := stringMember(m, "refresh_token")
	if err != nil {
		return false, err
	}
	return r != refresh, nil
}
