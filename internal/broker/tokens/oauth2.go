package tokens

import (
	"context"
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
)

// OAuth2 obtains access tokens with the client credentials grant (RFC 6749 §4.4), e.g. from the service clients of
// Keycloak, Authentik or Authelia. The client authenticates with client_secret_basic (RFC 6749 §2.3.1).
type OAuth2 struct {
	// TokenURL is the token endpoint: https (http only for a loopback host, for tests), no fragment or userinfo.
	TokenURL string
	// ClientID is the client's id: 1…256 printable ASCII bytes.
	ClientID string
	// ClientSecret is the client's secret: 1…1024 bytes.
	ClientSecret string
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
	if o.ClientSecret == "" {
		return errorf(ErrConfig, "oauth2 client secret is empty")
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

// form is the request body of the grant.
func (o *OAuth2) form() string {
	v := url.Values{"grant_type": {"client_credentials"}}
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
// "client/<ClientID>".
func (o *OAuth2) Issue(ctx context.Context, ttl time.Duration, now time.Time) (Issued, error) {
	if err := checkTTL(ttl); err != nil {
		return Issued{}, err
	}
	if err := o.check(); err != nil {
		return Issued{}, err
	}
	req := newRequest(ctx, http.MethodPost, o.TokenURL, strings.NewReader(o.form()), "application/x-www-form-urlencoded")
	// client_secret_basic: id and secret are form-urlencoded before they become the basic-auth pair.
	req.SetBasicAuth(url.QueryEscape(o.ClientID), url.QueryEscape(o.ClientSecret))
	b, err := call(o.Client, req, http.StatusOK)
	if err != nil {
		return Issued{}, err
	}
	token, expiresIn, err := parseOAuth2Token(b)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Value: []byte(token), Expires: now.Add(window(expiresIn, ttl)), Ref: "client/" + o.ClientID}, nil
}

// window is the shorter of expiresIn seconds and ttl (without overflow for a huge expiresIn).
func window(expiresIn int64, ttl time.Duration) time.Duration {
	if expiresIn > int64(ttl/time.Second) {
		return ttl
	}
	return time.Duration(expiresIn) * time.Second
}

// parseOAuth2Token returns the token and its lifetime in seconds of a token answer (RFC 6749 §5.1):
// "access_token" (1…8192 visible ASCII bytes), "token_type" "Bearer" in any case and a positive integer
// "expires_in" (required: a token without expiry is refused); unknown members are ignored.
func parseOAuth2Token(b []byte) (string, int64, error) {
	m, err := object(b)
	if err != nil {
		return "", 0, err
	}
	token, err := stringMember(m, "access_token")
	if err != nil {
		return "", 0, err
	}
	if !visible(token, oauthMaxToken) {
		return "", 0, errorf(ErrResponse, "access_token is not 1…%d visible ASCII bytes", oauthMaxToken)
	}
	typ, err := stringMember(m, "token_type")
	if err != nil {
		return "", 0, err
	}
	if !strings.EqualFold(typ, "bearer") {
		return "", 0, errorf(ErrResponse, "token_type is not bearer")
	}
	n, err := positiveMember(m, "expires_in")
	if err != nil {
		return "", 0, err
	}
	return token, n, nil
}
