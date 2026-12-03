// Package idptest is a fake OpenID Connect provider for tests (never imported by production code): discovery, a
// JWK set with one ES256 key, an authorization endpoint that a simulated browser (Browser) follows back to the
// client's loopback redirect, and a token endpoint that checks PKCE and issues ID tokens with the nonce of the
// authorization request. Tokens of any content can also be minted directly (Token) for negative tests.
package idptest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"
)

// Provider is a running fake IdP. Its fields may be changed between logins.
type Provider struct {
	srv *httptest.Server
	key *ecdsa.PrivateKey

	mu sync.Mutex
	// ClientID is the only client the provider knows.
	ClientID string
	// Subject and Groups go into the next tokens.
	Subject string
	Groups  []string
	// Now is the provider's clock (iat, exp); nil means time.Now.
	Now func() time.Time
	// Deny makes the authorization endpoint redirect back with error=access_denied.
	Deny bool
	// Claims are merged into the next tokens (nil deletes a claim), after the standard ones.
	Claims map[string]any
	codes  map[string]grant
}

type grant struct {
	challenge, redirect, nonce string
}

// New starts a provider (TLS, a fresh P-256 key) with client id "symbolon" and subject "user-1".
func New() *Provider {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	p := &Provider{key: key, ClientID: "symbolon", Subject: "user-1", codes: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	p.srv = httptest.NewTLSServer(mux)
	return p
}

// Close stops the provider.
func (p *Provider) Close() { p.srv.Close() }

// Issuer is the provider's issuer URL (https://127.0.0.1:<port>).
func (p *Provider) Issuer() string { return p.srv.URL }

// Client is an HTTP client that trusts the provider's certificate and follows no redirects.
func (p *Provider) Client() *http.Client {
	c := p.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// JWKS returns the provider's key set as published.
func (p *Provider) JWKS() []byte {
	pub, err := p.key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1",
		"use": "sig", "alg": "ES256", "x": b64(pub[1:33]), "y": b64(pub[33:])}}})
	return b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{"issuer": p.Issuer(), "authorization_endpoint": p.Issuer() + "/authorize",
		"token_endpoint": p.Issuer() + "/token", "jwks_uri": p.Issuer() + "/jwks",
		"code_challenge_methods_supported": []string{"S256"}, "response_types_supported": []string{"code"}})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(p.JWKS()) }

// redirectable accepts a loopback redirect (RFC 8252 §7.3) and a claimed https redirect of a mobile app (§7.2).
func redirectable(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && u.Hostname() == "127.0.0.1"
}

// authorize issues a code for a valid request and redirects to the client's redirect URI.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p.mu.Lock()
	defer p.mu.Unlock()
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || !redirectable(redirect) || q.Get("client_id") != p.ClientID ||
		q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	back := redirect.Query()
	back.Set("state", q.Get("state"))
	if p.Deny {
		back.Set("error", "access_denied")
	} else {
		code := b64(random())
		p.codes[code] = grant{challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), nonce: q.Get("nonce")}
		back.Set("code", code)
	}
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound) //nolint:gosec // G710: the fake provider of the tests redirects where it is told
}

func random() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

// token exchanges a code once, checking redirect, client and the PKCE verifier.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	g, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != p.ClientID ||
		r.PostForm.Get("redirect_uri") != g.redirect || b64(sum[:]) != g.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "refresh_token": "rt", "token_type": "Bearer",
		"id_token": p.Token(g.nonce)})
}

// Token mints an ID token for the nonce with the provider's current subject, groups and extra claims.
func (p *Provider) Token(nonce string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now().Unix()
	claims := map[string]any{"iss": p.Issuer(), "aud": p.ClientID, "azp": p.ClientID, "sub": p.Subject, "iat": now,
		"exp": now + 300, "nonce": nonce}
	if p.Groups != nil {
		claims["groups"] = p.Groups
	}
	for k, v := range p.Claims {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	return p.sign(claims)
}

func (p *Provider) sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	d := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, p.key, d[:])
	if err != nil {
		panic(err)
	}
	return input + "." + b64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// Browser simulates the system browser: it requests the authorization URL from the provider and follows the
// redirect to the client's loopback listener (the Open hook of idpflow.Config).
func (p *Provider) Browser(ctx context.Context, auth string) error {
	location, err := p.Authorize(ctx, auth)
	if err != nil {
		return err
	}
	back, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(back)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("idptest: the loopback listener refused the callback")
	}
	return nil
}

// Authorize simulates the browser of a mobile app: it requests the authorization URL and returns the redirect the
// platform hands to the app (spec/24 IP-8b) without following it.
func (p *Provider) Authorize(ctx context.Context, auth string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, auth, nil)
	if err != nil {
		return "", err
	}
	res, err := p.Client().Do(req)
	if err != nil {
		return "", err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound {
		return "", fmt.Errorf("idptest: authorize answered %d", res.StatusCode)
	}
	return res.Header.Get("Location"), nil
}
