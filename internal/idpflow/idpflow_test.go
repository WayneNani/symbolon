package idpflow_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/idpflow/idptest"
)

var sessionKey = make([]byte, 32)

func setup(t *testing.T) (*idptest.Provider, idpflow.Config, idpflow.Request) {
	t.Helper()
	p := idptest.New()
	t.Cleanup(p.Close)
	p.Groups = []string{"team"}
	var shown string
	c := idpflow.Config{HTTP: p.Client(), Open: p.Browser, Show: func(u string) { shown = u }, Timeout: 5 * time.Second}
	t.Cleanup(func() {
		if shown == "" {
			t.Error("the authorization URL was not shown")
		}
	})
	return p, c, idpflow.Request{Issuer: p.Issuer(), ClientID: "symbolon", Group: "team", SessionKey: sessionKey}
}

// TestLogin: discovery, PKCE, loopback callback, token request and the client's verification (spec/24 IP-5…IP-8).
func TestLogin(t *testing.T) {
	p, c, r := setup(t)
	res, err := c.Login(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Claims.Subject != "user-1" || res.IDToken == "" {
		t.Fatalf("%+v", res)
	}
	// The token binds the session key: verified with another nonce it fails.
	keys, err := oidc.ParseKeySet(p.JWKS())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.Verify(res.IDToken, keys, oidc.Expect{Issuer: p.Issuer(), ClientID: "symbolon", Group: "team",
		Nonce: oidc.Nonce([]byte{1}), Now: uint64(time.Now().Unix())}); !errors.Is(err, oidc.ErrToken) {
		t.Fatal("token not bound to the session key:", err)
	}
	// Scopes: openid, groups with a group, extra scopes.
	var got string
	c.Open = func(ctx context.Context, auth string) error {
		u, _ := url.Parse(auth)
		got = u.Query().Get("scope")
		return p.Browser(ctx, auth)
	}
	r.Group, p.Groups = "", nil
	r.Extra = []string{"profile"}
	if _, err := c.Login(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if got != "openid profile" {
		t.Fatalf("scope %q", got)
	}
}

func TestLoginFailures(t *testing.T) {
	ctx := context.Background()
	t.Run("denied", func(t *testing.T) {
		p, c, r := setup(t)
		p.Deny = true
		if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrDenied) {
			t.Fatal(err)
		}
	})
	t.Run("wrong group", func(t *testing.T) {
		p, c, r := setup(t)
		p.Groups = []string{"staff"}
		if _, err := c.Login(ctx, r); !errors.Is(err, oidc.ErrToken) {
			t.Fatal(err)
		}
	})
	t.Run("other issuer", func(t *testing.T) {
		_, c, r := setup(t)
		r.Issuer += "/"
		if _, err := c.Login(ctx, r); !errors.Is(err, oidc.ErrDiscovery) {
			t.Fatal(err)
		}
		c.Show("x")
	})
	t.Run("unreachable", func(t *testing.T) {
		_, c, r := setup(t)
		r.Issuer = "https://127.0.0.1:1"
		if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrHTTP) {
			t.Fatal(err)
		}
		c.Show("x")
	})
	t.Run("bad issuer URL", func(t *testing.T) {
		_, c, r := setup(t)
		r.Issuer = "https://bad host"
		if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrHTTP) {
			t.Fatal(err)
		}
		c.Show("x")
	})
	t.Run("status", func(t *testing.T) {
		p, c, r := setup(t)
		r.Issuer = p.Issuer() + "/nothing"
		if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrHTTP) {
			t.Fatal(err)
		}
		c.Show("x")
	})
	t.Run("token endpoint refuses", func(t *testing.T) {
		p, c, r := setup(t)
		c.Open = func(ctx context.Context, auth string) error {
			u, _ := url.Parse(auth)
			q := u.Query()
			q.Set("code_challenge", "forged")
			u.RawQuery = q.Encode()
			return p.Browser(ctx, u.String())
		}
		if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrHTTP) {
			t.Fatal(err)
		}
	})
	t.Run("token without sub", func(t *testing.T) {
		p, c, r := setup(t)
		p.Claims = map[string]any{"sub": nil}
		if _, err := c.Login(ctx, r); !errors.Is(err, oidc.ErrToken) {
			t.Fatal(err)
		}
	})
	t.Run("forged state", func(t *testing.T) {
		_, c, r := setup(t)
		c.Open = func(ctx context.Context, auth string) error {
			u, _ := url.Parse(auth)
			cb := u.Query().Get("redirect_uri") + "?state=forged&code=x"
			return get(ctx, cb)
		}
		if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrState) {
			t.Fatal(err)
		}
	})
	t.Run("no code", func(t *testing.T) {
		_, c, r := setup(t)
		c.Open = func(ctx context.Context, auth string) error {
			u, _ := url.Parse(auth)
			q := u.Query()
			// another path first (404, the flow goes on), then the callback without a code
			base := strings.TrimSuffix(q.Get("redirect_uri"), "/callback")
			if err := get(ctx, base+"/other"); err == nil {
				return errors.New("other path served")
			}
			return get(ctx, q.Get("redirect_uri")+"?state="+url.QueryEscape(q.Get("state")))
		}
		if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrState) {
			t.Fatal(err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		_, c, r := setup(t)
		c.Open = func(context.Context, string) error { return errors.New("no browser") }
		c.Timeout = 50 * time.Millisecond
		if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrTimeout) {
			t.Fatal(err)
		}
	})
	t.Run("listen", func(t *testing.T) {
		_, c, r := setup(t)
		c.Listen = func() (net.Listener, error) { return nil, errors.New("no port") }
		if _, err := c.Login(ctx, r); err == nil {
			t.Fatal("listen failure ignored")
		}
		c.Show("x")
	})
	t.Run("second callback", func(t *testing.T) {
		p, c, r := setup(t)
		c.Open = func(ctx context.Context, auth string) error {
			if err := p.Browser(ctx, auth); err != nil {
				return err
			}
			u, _ := url.Parse(auth)
			_ = get(ctx, u.Query().Get("redirect_uri")+"?state=late&code=y") // ignored: the first callback decides
			return nil
		}
		if _, err := c.Login(ctx, r); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("bad key set", func(t *testing.T) {
		p, c, r := setup(t)
		c.HTTP = &http.Client{Transport: rewrite{base: p.Client().Transport, path: "/jwks", body: `{"keys":[]}`}}
		if _, err := c.Login(ctx, r); !errors.Is(err, oidc.ErrKeySet) {
			t.Fatal(err)
		}
		c.Show("x")
	})
	t.Run("bad token response", func(t *testing.T) {
		p, c, r := setup(t)
		c.HTTP = &http.Client{Transport: rewrite{base: p.Client().Transport, path: "/token", body: `{"access_token":"x"}`},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if _, err := c.Login(ctx, r); !errors.Is(err, oidc.ErrResponse) {
			t.Fatal(err)
		}
	})
}

// TestDefaultsAndKeySet: no opener and no timeout (the caller's context ends the wait), an explicit clock, and a
// key set the IdP does not serve.
func TestDefaultsAndKeySet(t *testing.T) {
	p, c, r := setup(t)
	c.Now = time.Now
	if _, err := c.Login(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	c.Open, c.Timeout = nil, 0
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := c.Login(ctx, r); !errors.Is(err, idpflow.ErrTimeout) {
		t.Fatal(err)
	}
	c.HTTP = &http.Client{Transport: status{base: p.Client().Transport, path: "/jwks"}}
	if _, err := c.Login(context.Background(), r); !errors.Is(err, idpflow.ErrHTTP) {
		t.Fatal(err)
	}
}

// status answers one path with 404 and passes everything else through.
type status struct {
	base http.RoundTripper
	path string
}

func (s status) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != s.path {
		return s.base.RoundTrip(req)
	}
	return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Header: http.Header{}, Request: req}, nil
}

// TestDefaults: the zero configuration listens on 127.0.0.1 and follows no redirects.
func TestDefaults(t *testing.T) {
	p := idptest.New()
	defer p.Close()
	c := idpflow.Config{Open: p.Browser, Timeout: 50 * time.Millisecond}
	// The default client does not trust the test certificate: discovery fails over TLS.
	if _, err := c.Login(context.Background(), idpflow.Request{Issuer: p.Issuer(), ClientID: "symbolon"}); !errors.Is(err, idpflow.ErrHTTP) {
		t.Fatal(err)
	}
}

func get(ctx context.Context, u string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return nil
}

// rewrite answers one path with a fixed body and passes everything else through.
type rewrite struct {
	base       http.RoundTripper
	path, body string
}

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != r.path {
		return r.base.RoundTrip(req)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(r.body)), Header: http.Header{},
		Request: req, ContentLength: -1}, nil
}

// TestClaimedRedirect: the flow of a mobile app (spec/24 IP-8b): no listener; the redirect the platform hands over is
// checked against the redirect URI and the state before its code is exchanged.
func TestClaimedRedirect(t *testing.T) {
	p, c, r := setup(t)
	c.Show("shown") // nothing is shown or opened by the flow itself
	ctx := context.Background()
	const redirect = "https://symbolon.example.org/idp-callback"
	if _, err := c.Begin(ctx, r, "http://127.0.0.1:1/callback"); !errors.Is(err, oidc.ErrPolicy) {
		t.Fatal("a loopback redirect as a claimed one:", err)
	}
	f, err := c.Begin(ctx, r, redirect)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(f.URL)
	if u.Query().Get("redirect_uri") != redirect || u.Query().Get("code_challenge_method") != "S256" {
		t.Fatal(f.URL)
	}
	back, err := p.Authorize(ctx, f.URL)
	if err != nil {
		t.Fatal(err)
	}
	// Another app's callback without this login's state, or for another target, is refused.
	for _, cb := range []string{redirect + "?code=x&state=forged", strings.Replace(back, "symbolon.", "evil.", 1)} {
		if _, err := f.Code(cb); !errors.Is(err, idpflow.ErrState) {
			t.Fatalf("%q: %v", cb, err)
		}
	}
	code, err := f.Code(back)
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.Finish(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if res.Claims.Subject != "user-1" {
		t.Fatalf("%+v", res.Claims)
	}
	// The code is used once (the IdP refuses it again), and an IdP error with the state is ErrDenied.
	if _, err := f.Finish(ctx, code); !errors.Is(err, idpflow.ErrHTTP) {
		t.Fatal(err)
	}
	p.Deny = true
	f, err = c.Begin(ctx, r, redirect)
	if err != nil {
		t.Fatal(err)
	}
	back, err = p.Authorize(ctx, f.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Code(back); !errors.Is(err, idpflow.ErrDenied) {
		t.Fatal(err)
	}
	// Discovery fails: no flow.
	r.Issuer += "/gone"
	if _, err := c.Begin(ctx, r, redirect); err == nil {
		t.Fatal("flow without discovery")
	}
}
