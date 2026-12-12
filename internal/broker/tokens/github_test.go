package tokens

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// appKey is the GitHub App key of the tests (generated once).
var appKey = sync.OnceValue(func() *crypto.RS256Key {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return must(crypto.NewRS256Key(k))
})

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// fakeGHS is the installation token the fake hands out; it is assembled at run time so that secret scanners do not
// take the test for a leaked GitHub token.
var fakeGHS = "ghs_" + strings.Repeat("x", 36)

// githubAnswer is the default answer of the fake: a token valid for an hour with many unknown members.
func githubAnswer(expires time.Time) string {
	return `{"token":"` + fakeGHS + `","expires_at":"` + expires.Format(time.RFC3339) +
		`","permissions":{"issues":"write","contents":"read"},"repository_selection":"selected","repositories":[{"id":1,"name":"r"}],"single_file":null,"has_multiple_single_files":false}`
}

// fakeGitHub checks the access-token request and answers with answer (status 201) unless it is overridden.
type fakeGitHub struct {
	t      *testing.T
	appID  int64
	body   string
	answer func(w http.ResponseWriter)
	calls  int
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := g.t
	g.calls++
	if r.Method != http.MethodPost || r.URL.Path != "/api/v3/app/installations/4242/access_tokens" {
		t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
	}
	for k, v := range map[string]string{"Accept": "application/vnd.github+json", "X-Github-Api-Version": "2022-11-28",
		"Content-Type": "application/json", "User-Agent": "symbolon-broker"} {
		if r.Header.Get(k) != v {
			t.Errorf("header %s: %q", k, r.Header.Get(k))
		}
	}
	g.checkJWT(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		t.Error("no bearer")
	}
	g.body = readAll(t, r)
	if g.answer != nil {
		g.answer(w)
		return
	}
	reply(w, 201, githubAnswer(now.Add(time.Hour)))
}

// checkJWT verifies the app JWT with the public key.
func (g *fakeGitHub) checkJWT(jwt string) {
	t := g.t
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Errorf("jwt has %d parts", len(parts))
		return
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || string(header) != `{"alg":"RS256","typ":"JWT"}` {
		t.Errorf("header %q %v", header, err)
	}
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	want := fmt.Sprintf(`{"iat":%d,"exp":%d,"iss":"%d"}`, now.Unix()-60, now.Unix()+540, g.appID)
	if err != nil || string(claims) != want {
		t.Errorf("claims %s, want %s (%v)", claims, want, err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Errorf("signature encoding: %v", err)
	}
	if err := appKey().Public().VerifyJWS(crypto.JWSAlgRS256, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		t.Errorf("signature: %v", err)
	}
}

func githubConfig(t *testing.T, g *fakeGitHub, useTLS bool) *GitHubApp {
	u, c := server(t, useTLS, g.ServeHTTP)
	return &GitHubApp{API: u + "/api/v3", AppID: g.appID, InstallationID: 4242, Key: appKey(), Client: c}
}

func TestGitHubIssue(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		g := &fakeGitHub{t: t, appID: 123456}
		app := githubConfig(t, g, useTLS)
		is, err := app.Issue(context.Background(), 10*time.Minute, now)
		if err != nil {
			t.Fatal(err)
		}
		if string(is.Value) != fakeGHS {
			t.Fatal("value")
		}
		if !is.Expires.Equal(now.Add(10 * time.Minute)) {
			t.Fatalf("expires %v", is.Expires)
		}
		if is.Ref != "installation/4242" {
			t.Fatalf("ref %q", is.Ref)
		}
		if g.body != `{}` {
			t.Fatalf("body %s", g.body)
		}
	}
}

func TestGitHubIssueNarrowed(t *testing.T) {
	g := &fakeGitHub{t: t, appID: 1}
	app := githubConfig(t, g, true)
	app.Repositories = []string{"web-01", "Repo.name_x"}
	app.Permissions = map[string]string{"issues": "write", "contents": "read", "administration": "admin"}
	if _, err := app.Issue(context.Background(), time.Minute, now); err != nil {
		t.Fatal(err)
	}
	want := `{"repositories":["web-01","Repo.name_x"],"permissions":{"administration":"admin","contents":"read","issues":"write"}}`
	if g.body != want {
		t.Fatalf("body %s", g.body)
	}
	g.body = ""
	app.Repositories = nil
	app.Permissions = map[string]string{"issues": "read"}
	if _, err := app.Issue(context.Background(), time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if g.body != `{"permissions":{"issues":"read"}}` {
		t.Fatalf("body %s", g.body)
	}
}

// TestGitHubExpires: Expires is the earlier of expires_at and now+ttl.
func TestGitHubExpires(t *testing.T) {
	for _, tc := range []struct {
		expiresAt time.Time
		ttl       time.Duration
		want      time.Time
	}{
		{now.Add(time.Hour), 2 * time.Hour, now.Add(time.Hour)},
		{now.Add(time.Hour), time.Hour, now.Add(time.Hour)},
		{now.Add(time.Hour), time.Hour - time.Nanosecond, now.Add(time.Hour - time.Nanosecond)},
		{now.Add(time.Second), time.Minute, now.Add(time.Second)},
	} {
		g := &fakeGitHub{t: t, appID: 7}
		g.answer = func(w http.ResponseWriter) { reply(w, 201, githubAnswer(tc.expiresAt)) }
		is, err := githubConfig(t, g, false).Issue(context.Background(), tc.ttl, now)
		if err != nil {
			t.Fatal(err)
		}
		if !is.Expires.Equal(tc.want) {
			t.Errorf("expires %v, want %v", is.Expires, tc.want)
		}
	}
}

func TestGitHubConfig(t *testing.T) {
	ok := func() *GitHubApp {
		return &GitHubApp{API: "https://api.github.com", AppID: 1, InstallationID: 1, Key: appKey(), Client: NewClient(nil)}
	}
	if err := ok().check(); err != nil {
		t.Fatal(err)
	}
	edge := ok()
	edge.Repositories = make([]string, 100)
	for i := range edge.Repositories {
		edge.Repositories[i] = strings.Repeat("r", 100)
	}
	edge.Permissions = map[string]string{}
	for i := range 64 {
		edge.Permissions[strings.Repeat("p", i+1)] = "read"
	}
	if err := edge.check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*GitHubApp){
		"api http":        func(g *GitHubApp) { g.API = "http://api.github.com" },
		"api slash":       func(g *GitHubApp) { g.API = "https://api.github.com/" },
		"app id zero":     func(g *GitHubApp) { g.AppID = 0 },
		"app id negative": func(g *GitHubApp) { g.AppID = -1 },
		"installation 0":  func(g *GitHubApp) { g.InstallationID = 0 },
		"installation -1": func(g *GitHubApp) { g.InstallationID = -1 },
		"key nil":         func(g *GitHubApp) { g.Key = nil },
		"repos 101":       func(g *GitHubApp) { g.Repositories = make([]string, 101) },
		"repo empty":      func(g *GitHubApp) { g.Repositories = []string{"a", ""} },
		"repo long":       func(g *GitHubApp) { g.Repositories = []string{strings.Repeat("r", 101)} },
		"repo owner":      func(g *GitHubApp) { g.Repositories = []string{"owner/name"} },
		"perm key":        func(g *GitHubApp) { g.Permissions = map[string]string{"Issues": "read"} },
		"perm key empty":  func(g *GitHubApp) { g.Permissions = map[string]string{"": "read"} },
		"perm key long":   func(g *GitHubApp) { g.Permissions = map[string]string{strings.Repeat("p", 65): "read"} },
		"perm level":      func(g *GitHubApp) { g.Permissions = map[string]string{"issues": "none"} },
		"perm level case": func(g *GitHubApp) { g.Permissions = map[string]string{"issues": "Write"} },
		"perms 65": func(g *GitHubApp) {
			g.Permissions = map[string]string{}
			for i := range 65 {
				g.Permissions[strings.Repeat("p", i+1)] = "read"
			}
		},
		"client nil": func(g *GitHubApp) { g.Client = nil },
	} {
		g := ok()
		mut(g)
		_, err := g.Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, ttl := range []time.Duration{0, -1} {
		_, err := ok().Issue(context.Background(), ttl, now)
		isErr(t, err, ErrConfig)
	}
}

func TestGitHubRefusals(t *testing.T) {
	future := now.Add(time.Hour).Format(time.RFC3339)
	for name, tc := range map[string]struct {
		status int
		ctype  string
		body   string
		want   error
	}{
		"unprocessable":     {422, "application/json", `{"message":"x"}`, ErrUpstream},
		"ok not created":    {200, "application/json", githubAnswer(now.Add(time.Hour)), ErrUpstream},
		"redirect":          {301, "application/json", `{}`, ErrUpstream},
		"content type":      {201, "text/plain", githubAnswer(now.Add(time.Hour)), ErrResponse},
		"malformed":         {201, "application/json", `{"token":`, ErrResponse},
		"array":             {201, "application/json", `[1]`, ErrResponse},
		"token missing":     {201, "application/json", `{"expires_at":"` + future + `"}`, ErrResponse},
		"token number":      {201, "application/json", `{"token":5,"expires_at":"` + future + `"}`, ErrResponse},
		"token null":        {201, "application/json", `{"token":null,"expires_at":"` + future + `"}`, ErrResponse},
		"token empty":       {201, "application/json", `{"token":"","expires_at":"` + future + `"}`, ErrResponse},
		"token long":        {201, "application/json", `{"token":"` + strings.Repeat("t", 256) + `","expires_at":"` + future + `"}`, ErrResponse},
		"token space":       {201, "application/json", `{"token":"ghs_a b","expires_at":"` + future + `"}`, ErrResponse},
		"token control":     {201, "application/json", `{"token":"ghs_a\u0000","expires_at":"` + future + `"}`, ErrResponse},
		"token non-ascii":   {201, "application/json", `{"token":"ghs_é","expires_at":"` + future + `"}`, ErrResponse},
		"expires missing":   {201, "application/json", `{"token":"ghs_a"}`, ErrResponse},
		"expires number":    {201, "application/json", `{"token":"ghs_a","expires_at":1765537200}`, ErrResponse},
		"expires not rfc":   {201, "application/json", `{"token":"ghs_a","expires_at":"2026-12-12 11:00:00"}`, ErrResponse},
		"expires past":      {201, "application/json", `{"token":"ghs_a","expires_at":"2026-12-12T09:59:59Z"}`, ErrResponse},
		"expires now":       {201, "application/json", `{"token":"ghs_a","expires_at":"2026-12-12T10:00:00Z"}`, ErrResponse},
		"oversized":         {201, "application/json", githubAnswer(now.Add(time.Hour))[:10] + strings.Repeat(" ", MaxBody) + `}`, ErrResponse},
		"members case-fold": {201, "application/json", `{"Token":"ghs_a","Expires_At":"` + future + `"}`, ErrResponse},
	} {
		g := &fakeGitHub{t: t, appID: 9}
		g.answer = func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", tc.ctype)
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}
		_, err := githubConfig(t, g, false).Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if strings.Contains(fmt.Sprint(err), "ghs_") {
			t.Errorf("%s: token in error", name)
		}
	}
	// Edges that pass: 255 bytes, every visible character, an offset in expires_at.
	for _, body := range []string{
		`{"token":"` + strings.Repeat("t", 255) + `","expires_at":"` + future + `"}`,
		`{"token":"!~","expires_at":"2026-12-12T12:00:00+01:00"}`,
	} {
		_, _, err := parseGitHubToken([]byte(body), now)
		if err != nil {
			t.Errorf("%s: %v", body, err)
		}
	}
	var m map[string]any
	if json.Unmarshal([]byte(githubAnswer(now)), &m) != nil {
		t.Fatal("fixture is not JSON")
	}
}

func TestEarlier(t *testing.T) {
	a, b := now, now.Add(time.Nanosecond)
	if !earlier(a, b).Equal(a) || !earlier(b, a).Equal(a) || !earlier(a, a).Equal(a) {
		t.Fatal("earlier")
	}
}
