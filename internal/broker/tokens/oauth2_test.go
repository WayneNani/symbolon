package tokens

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeIdP checks the client credentials request and answers with answer (default: a 300 s bearer token).
type fakeIdP struct {
	t        *testing.T
	id       string
	secret   string
	scope    string // "" = must be absent
	audience string // "" = must be absent
	answer   func(w http.ResponseWriter)
	calls    int
}

func (p *fakeIdP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := p.t
	p.calls++
	if r.Method != http.MethodPost || r.URL.Path != "/realms/a/token" || r.URL.RawQuery != "x=1" {
		t.Errorf("unexpected %s %s", r.Method, r.URL)
	}
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Errorf("content type %q", r.Header.Get("Content-Type"))
	}
	if r.Header.Get("Accept") != "application/json" {
		t.Errorf("accept %q", r.Header.Get("Accept"))
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		t.Error("no basic auth")
	}
	// client_secret_basic: both halves are form-urlencoded.
	id, err1 := url.QueryUnescape(user)
	secret, err2 := url.QueryUnescape(pass)
	if err1 != nil || err2 != nil || id != p.id || secret != p.secret {
		t.Errorf("credentials %q %q", user, pass)
	}
	body := readAll(t, r)
	form, err := url.ParseQuery(body)
	if err != nil {
		t.Errorf("form %v", err)
	}
	want := url.Values{"grant_type": {"client_credentials"}}
	if p.scope != "" {
		want["scope"] = []string{p.scope}
	}
	if p.audience != "" {
		want["audience"] = []string{p.audience}
	}
	if want.Encode() != form.Encode() {
		t.Errorf("form %q, want %q", form.Encode(), want.Encode())
	}
	if p.answer != nil {
		p.answer(w)
		return
	}
	reply(w, 200, `{"access_token":"eyJ.access.token","token_type":"Bearer","expires_in":300,"refresh_expires_in":0,"not-before-policy":0,"scope":"profile"}`)
}

func oauthConfig(t *testing.T, p *fakeIdP, useTLS bool) *OAuth2 {
	u, c := server(t, useTLS, p.ServeHTTP)
	return &OAuth2{TokenURL: u + "/realms/a/token?x=1", ClientID: p.id, ClientSecret: p.secret, Client: c}
}

func TestOAuth2Issue(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		p := &fakeIdP{t: t, id: "agent client:1%+", secret: "s3cr&t =:/+%é", scope: "repo:read a!b~", audience: "https://api.example.org"}
		o := oauthConfig(t, p, useTLS)
		o.Scopes = []string{"repo:read", "a!b~"}
		o.Audience = p.audience
		is, err := o.Issue(context.Background(), 10*time.Minute, now)
		if err != nil {
			t.Fatal(err)
		}
		if string(is.Value) != "eyJ.access.token" {
			t.Fatal("value")
		}
		if !is.Expires.Equal(now.Add(300 * time.Second)) {
			t.Fatalf("expires %v", is.Expires)
		}
		if is.Ref != "client/agent client:1%+" {
			t.Fatalf("ref %q", is.Ref)
		}
	}
	// Neither scope nor audience.
	p := &fakeIdP{t: t, id: "c", secret: "s"}
	if _, err := oauthConfig(t, p, false).Issue(context.Background(), time.Minute, now); err != nil {
		t.Fatal(err)
	}
}

func TestOAuth2Expires(t *testing.T) {
	for _, tc := range []struct {
		expiresIn string
		ttl       time.Duration
		want      time.Duration
	}{
		{"300", 10 * time.Minute, 300 * time.Second},
		{"3600", 10 * time.Minute, 10 * time.Minute},
		{"600", 10 * time.Minute, 10 * time.Minute},
		{"1", 1500 * time.Millisecond, time.Second},
		{"2", 1500 * time.Millisecond, 1500 * time.Millisecond},
		{"1", 500 * time.Millisecond, 500 * time.Millisecond},
		{"9223372036854775807", time.Minute, time.Minute},
	} {
		p := &fakeIdP{t: t, id: "c", secret: "s"}
		p.answer = func(w http.ResponseWriter) {
			reply(w, 200, `{"access_token":"a","token_type":"bearer","expires_in":`+tc.expiresIn+`}`)
		}
		is, err := oauthConfig(t, p, false).Issue(context.Background(), tc.ttl, now)
		if err != nil {
			t.Fatal(err)
		}
		if !is.Expires.Equal(now.Add(tc.want)) {
			t.Errorf("expires_in %s ttl %v: %v, want %v", tc.expiresIn, tc.ttl, is.Expires.Sub(now), tc.want)
		}
	}
}

func TestOAuth2Config(t *testing.T) {
	ok := func() *OAuth2 {
		return &OAuth2{TokenURL: "https://idp.example.org/token", ClientID: "c", ClientSecret: "s", Client: NewClient(nil)}
	}
	if err := ok().check(); err != nil {
		t.Fatal(err)
	}
	edge := ok()
	edge.TokenURL = "https://idp.example.org/realms/a/protocol/openid-connect/token?a=b"
	edge.ClientID = strings.Repeat(" ", 256)
	edge.ClientSecret = strings.Repeat("\x00", 1024)
	edge.Audience = strings.Repeat("~", 256)
	edge.Scopes = make([]string, 32)
	for i := range edge.Scopes {
		edge.Scopes[i] = strings.Repeat("!", 128)
	}
	if err := edge.check(); err != nil {
		t.Fatal(err)
	}
	edge.Scopes = []string{"#[]^", "\x21\x23\x5b\x5d\x7e"}
	if err := edge.check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*OAuth2){
		"url http":         func(o *OAuth2) { o.TokenURL = "http://idp.example.org/token" },
		"url fragment":     func(o *OAuth2) { o.TokenURL = "https://idp.example.org/token#x" },
		"url userinfo":     func(o *OAuth2) { o.TokenURL = "https://c:s@idp.example.org/token" },
		"id empty":         func(o *OAuth2) { o.ClientID = "" },
		"id long":          func(o *OAuth2) { o.ClientID = strings.Repeat("c", 257) },
		"id control":       func(o *OAuth2) { o.ClientID = "c\n" },
		"id non-ascii":     func(o *OAuth2) { o.ClientID = "ć" },
		"secret empty":     func(o *OAuth2) { o.ClientSecret = "" },
		"secret long":      func(o *OAuth2) { o.ClientSecret = strings.Repeat("s", 1025) },
		"scopes 33":        func(o *OAuth2) { o.Scopes = make([]string, 33) },
		"scope empty":      func(o *OAuth2) { o.Scopes = []string{"a", ""} },
		"scope long":       func(o *OAuth2) { o.Scopes = []string{strings.Repeat("s", 129)} },
		"scope space":      func(o *OAuth2) { o.Scopes = []string{"a b"} },
		"scope quote":      func(o *OAuth2) { o.Scopes = []string{`a"`} },
		"scope backslash":  func(o *OAuth2) { o.Scopes = []string{`a\`} },
		"scope del":        func(o *OAuth2) { o.Scopes = []string{"a\x7f"} },
		"audience long":    func(o *OAuth2) { o.Audience = strings.Repeat("a", 257) },
		"audience control": func(o *OAuth2) { o.Audience = "a\x00" },
		"client nil":       func(o *OAuth2) { o.Client = nil },
	} {
		o := ok()
		mut(o)
		_, err := o.Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, ttl := range []time.Duration{0, -1} {
		_, err := ok().Issue(context.Background(), ttl, now)
		isErr(t, err, ErrConfig)
	}
}

func TestOAuth2Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		ctype  string
		body   string
		want   error
	}{
		"bad request":      {400, "application/json", `{"error":"invalid_client"}`, ErrUpstream},
		"unauthorized":     {401, "application/json", `{"error":"invalid_client"}`, ErrUpstream},
		"created":          {201, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":1}`, ErrUpstream},
		"redirect":         {302, "application/json", `{}`, ErrUpstream},
		"content type":     {200, "text/html", `{"access_token":"tok_a","token_type":"bearer","expires_in":1}`, ErrResponse},
		"form answer":      {200, "application/x-www-form-urlencoded", `access_token=tok_a&token_type=bearer&expires_in=1`, ErrResponse},
		"malformed":        {200, "application/json", `{"access_token":"tok_a"`, ErrResponse},
		"string":           {200, "application/json", `"tok_a"`, ErrResponse},
		"token missing":    {200, "application/json", `{"token_type":"bearer","expires_in":1}`, ErrResponse},
		"token empty":      {200, "application/json", `{"access_token":"","token_type":"bearer","expires_in":1}`, ErrResponse},
		"token number":     {200, "application/json", `{"access_token":1,"token_type":"bearer","expires_in":1}`, ErrResponse},
		"token space":      {200, "application/json", `{"access_token":"tok_a b","token_type":"bearer","expires_in":1}`, ErrResponse},
		"token newline":    {200, "application/json", `{"access_token":"tok_a\r\nX: y","token_type":"bearer","expires_in":1}`, ErrResponse},
		"token long":       {200, "application/json", `{"access_token":"tok_` + strings.Repeat("a", 8189) + `","token_type":"bearer","expires_in":1}`, ErrResponse},
		"type missing":     {200, "application/json", `{"access_token":"tok_a","expires_in":1}`, ErrResponse},
		"type mac":         {200, "application/json", `{"access_token":"tok_a","token_type":"mac","expires_in":1}`, ErrResponse},
		"type dpop":        {200, "application/json", `{"access_token":"tok_a","token_type":"DPoP","expires_in":1}`, ErrResponse},
		"type number":      {200, "application/json", `{"access_token":"tok_a","token_type":1,"expires_in":1}`, ErrResponse},
		"type bearer ws":   {200, "application/json", `{"access_token":"tok_a","token_type":"bearer ","expires_in":1}`, ErrResponse},
		"expires missing":  {200, "application/json", `{"access_token":"tok_a","token_type":"bearer"}`, ErrResponse},
		"expires zero":     {200, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":0}`, ErrResponse},
		"expires negative": {200, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":-1}`, ErrResponse},
		"expires fraction": {200, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":1.5}`, ErrResponse},
		"expires exponent": {200, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":1e3}`, ErrResponse},
		"expires string":   {200, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":"300"}`, ErrResponse},
		"expires null":     {200, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":null}`, ErrResponse},
		"expires huge":     {200, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":9223372036854775808}`, ErrResponse},
		"oversized":        {200, "application/json", `{"access_token":"tok_a","token_type":"bearer","expires_in":1,"x":"` + strings.Repeat("a", MaxBody) + `"}`, ErrResponse},
	} {
		p := &fakeIdP{t: t, id: "c", secret: "s"}
		p.answer = func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", tc.ctype)
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}
		_, err := oauthConfig(t, p, false).Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if strings.Contains(fmt.Sprint(err), "tok_") {
			t.Errorf("%s: token in error", name)
		}
	}
	// Edges that pass.
	for _, body := range []string{
		`{"access_token":"` + strings.Repeat("a", 8192) + `","token_type":"BEARER","expires_in":1}`,
		`{"access_token":"!~","token_type":"bEaReR","expires_in":9223372036854775807}`,
	} {
		if _, err := parseOAuth2Token([]byte(body), ""); err != nil {
			t.Errorf("%.40s: %v", body, err)
		}
	}
}

func TestWindow(t *testing.T) {
	for _, tc := range []struct {
		in   int64
		ttl  time.Duration
		want time.Duration
	}{
		{1, time.Second, time.Second},
		{2, time.Second, time.Second},
		{1, 2 * time.Second, time.Second},
		{1, 1999 * time.Millisecond, time.Second},
		{2, 1999 * time.Millisecond, 1999 * time.Millisecond},
		{1 << 62, time.Hour, time.Hour},
	} {
		if got := window(tc.in, tc.ttl); got != tc.want {
			t.Errorf("window(%d, %v) = %v, want %v", tc.in, tc.ttl, got, tc.want)
		}
	}
}

// fakeHA is a token endpoint of Home Assistant (/auth/token): the refresh token grant of a public client (client_id
// in the body, no client authentication) or, with secret, of a confidential one (client_secret_basic).
type fakeHA struct {
	t       *testing.T
	id      string
	secret  string // "" = public client
	refresh string
	scope   string
	answer  string // default: a 1800 s bearer token
	forms   []url.Values
}

func (h *fakeHA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := h.t
	if r.Method != http.MethodPost || r.URL.Path != "/auth/token" {
		t.Errorf("unexpected %s %s", r.Method, r.URL)
	}
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Errorf("content type %q", r.Header.Get("Content-Type"))
	}
	user, pass, basic := r.BasicAuth()
	form, err := url.ParseQuery(readAll(t, r))
	if err != nil {
		t.Errorf("form %v", err)
	}
	h.forms = append(h.forms, form)
	want := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {h.refresh}}
	if h.secret == "" {
		want.Set("client_id", h.id)
		if basic {
			t.Error("basic auth of a public client")
		}
	} else if user != url.QueryEscape(h.id) || pass != url.QueryEscape(h.secret) {
		t.Errorf("basic auth %q %q", user, pass)
	}
	if h.scope != "" {
		want.Set("scope", h.scope)
	}
	if form.Encode() != want.Encode() {
		t.Errorf("form %q, want %q", form.Encode(), want.Encode())
		reply(w, 400, `{"error":"invalid_grant"}`)
		return
	}
	if h.answer != "" {
		reply(w, 200, h.answer)
		return
	}
	reply(w, 200, `{"access_token":"tok_ha.access","token_type":"Bearer","expires_in":1800}`)
}

func haConfig(t *testing.T, h *fakeHA) *OAuth2 {
	u, c := server(t, true, h.ServeHTTP)
	return &OAuth2{TokenURL: u + "/auth/token", ClientID: h.id, ClientSecret: h.secret, RefreshToken: h.refresh,
		Client: c}
}

// TestOAuth2Refresh: the refresh token grant of a public client (Home Assistant) and of a confidential one, the
// window of the 1800 s token and the rotation flag (the new refresh token is dropped).
func TestOAuth2Refresh(t *testing.T) {
	h := &fakeHA{t: t, id: "https://agent.example.org/", refresh: "rt-" + strings.Repeat("0a", 20)}
	o := haConfig(t, h)
	is, err := o.Issue(context.Background(), time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if string(is.Value) != "tok_ha.access" || !is.Expires.Equal(now.Add(1800*time.Second)) ||
		is.Ref != "client/https://agent.example.org/" || is.Rotated {
		t.Fatalf("%v %s %v", is.Expires, is.Ref, is.Rotated)
	}
	// The same refresh token in the answer is no rotation; another one is, and goes nowhere.
	for answer, rotated := range map[string]bool{
		`{"access_token":"tok_a","token_type":"bearer","expires_in":60,"refresh_token":"` + h.refresh + `"}`: false,
		`{"access_token":"tok_a","token_type":"bearer","expires_in":60,"refresh_token":"rt-new"}`:            true,
		`{"access_token":"tok_a","token_type":"bearer","expires_in":60,"refresh_token":""}`:                  true,
	} {
		h.answer = answer
		is, err := o.Issue(context.Background(), time.Minute, now)
		if err != nil {
			t.Fatal(err)
		}
		if is.Rotated != rotated {
			t.Errorf("%s: rotated %v", answer, is.Rotated)
		}
		if strings.Contains(fmt.Sprintf("%v %+v %#v", is, is, is), "rt-new") {
			t.Fatal("the new refresh token leaked")
		}
	}
	for _, answer := range []string{
		`{"access_token":"tok_a","token_type":"bearer","expires_in":60,"refresh_token":1}`,
		`{"access_token":"tok_a","token_type":"bearer","expires_in":60,"refresh_token":null}`,
	} {
		h.answer = answer
		_, err := o.Issue(context.Background(), time.Minute, now)
		isErr(t, err, ErrResponse)
	}
	// A confidential client with a scope: client_secret_basic, no client_id in the body.
	c := &fakeHA{t: t, id: "agent", secret: "s3cr&t", refresh: "rt", scope: "api.read"}
	co := haConfig(t, c)
	co.Scopes = []string{"api.read"}
	if _, err := co.Issue(context.Background(), time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if len(c.forms) != 1 || c.forms[0].Has("client_id") {
		t.Fatal(c.forms)
	}
	// The client credentials grant never reports a rotation, whatever the answer carries.
	p := &fakeIdP{t: t, id: "c", secret: "s"}
	p.answer = func(w http.ResponseWriter) {
		reply(w, 200, `{"access_token":"a","token_type":"bearer","expires_in":60,"refresh_token":"x"}`)
	}
	if is, err := oauthConfig(t, p, false).Issue(context.Background(), time.Minute, now); err != nil || is.Rotated {
		t.Fatal(err, is.Rotated)
	}
}

// TestOAuth2RefreshConfig: a refresh token of visible ASCII up to 4096 bytes; without one the client secret is
// required, with one it is optional.
func TestOAuth2RefreshConfig(t *testing.T) {
	base := func() *OAuth2 {
		return &OAuth2{TokenURL: "https://ha.example.org/auth/token", ClientID: "https://agent.example.org/",
			RefreshToken: strings.Repeat("r", oauthMaxRefresh), Client: NewClient(nil)}
	}
	if err := base().check(); err != nil {
		t.Fatal(err)
	}
	withSecret := base()
	withSecret.ClientSecret = "s"
	if err := withSecret.check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*OAuth2){
		"refresh long":    func(o *OAuth2) { o.RefreshToken = strings.Repeat("r", oauthMaxRefresh+1) },
		"refresh space":   func(o *OAuth2) { o.RefreshToken = "a b" },
		"refresh newline": func(o *OAuth2) { o.RefreshToken = "a\n" },
		"no grant":        func(o *OAuth2) { o.RefreshToken = "" },
		"secret long":     func(o *OAuth2) { o.ClientSecret = strings.Repeat("s", oauthMaxSecret+1) },
	} {
		o := base()
		mut(o)
		if err := o.check(); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
