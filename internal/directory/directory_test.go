package directory_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/internal/directory"
)

// fakeSCIM serves groups and users; handlers may be replaced per test.
func fakeSCIM(t *testing.T, groups string, users map[string]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /scim/v2/Groups", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("filter") != `displayName eq "team"` {
			http.Error(w, "bad filter", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(groups))
	})
	mux.HandleFunc("GET /scim/v2/Users/{id}", func(w http.ResponseWriter, r *http.Request) {
		u, ok := users[r.PathValue("id")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(u))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

const teamGroup = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"Resources":[` +
	`{"id":"g1","displayName":"team","members":[{"value":"u1","display":"Alice"},{"value":"u2"},{"value":"u3"}]},` +
	`{"id":"g2","displayName":"team-ops","members":[]}]}`

var teamUsers = map[string]string{
	"u1": `{"id":"u1","userName":"Alice","active":true,"emails":[{"value":"alice@example.org"}]}`,
	"u2": `{"id":"u2","userName":"bob"}`,
	"u3": `{"id":"u3","userName":"carol","active":false}`,
}

func TestSCIM(t *testing.T) {
	srv := fakeSCIM(t, teamGroup, teamUsers)
	s := directory.SCIM{Base: srv.URL + "/scim/v2/", Token: "secret", HTTP: srv.Client()}
	got, err := s.Members(context.Background(), "team")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "alice,bob" {
		t.Fatalf("members %v", got)
	}
}

func TestSCIMFailures(t *testing.T) {
	ctx := context.Background()
	many := make([]string, directory.MaxMembers+1)
	for i := range many {
		many[i] = fmt.Sprintf(`{"value":"u%d"}`, i)
	}
	for name, c := range map[string]struct {
		base, group, groups string
		users               map[string]string
		token               string
		want                error
	}{
		"http base":         {base: "http://x.example.org", group: "team", want: directory.ErrConfig},
		"base with query":   {base: "SRV/scim/v2?x=1", group: "team", want: directory.ErrConfig},
		"base without host": {base: "https:///scim", group: "team", want: directory.ErrConfig},
		"base with user":    {base: "https://u@x.example.org", group: "team", want: directory.ErrConfig},
		"base unparsable":   {base: "https://[::1", group: "team", want: directory.ErrConfig},
		"quote in group":    {base: "SRV/scim/v2", group: `te"am`, want: directory.ErrConfig},
		"wrong token":       {base: "SRV/scim/v2", group: "team", groups: teamGroup, token: "x", want: directory.ErrHTTP},
		"unreachable":       {base: "https://127.0.0.1:1/scim/v2", group: "team", want: directory.ErrHTTP},
		"no such group":     {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[]}`, want: directory.ErrGroup},
		"two groups":        {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[{"displayName":"team"},{"displayName":"team"}]}`, want: directory.ErrGroup},
		"duplicate member":  {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[],"resources":[]}`, want: directory.ErrFormat},
		"trailing data":     {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[]} x`, want: directory.ErrFormat},
		"too deep":          {base: "SRV/scim/v2", group: "team", groups: `{"a":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}`, want: directory.ErrFormat},
		"not json":          {base: "SRV/scim/v2", group: "team", groups: `{`, want: directory.ErrFormat},
		"wrong type":        {base: "SRV/scim/v2", group: "team", groups: `{"Resources":1}`, want: directory.ErrFormat},
		"too large":         {base: "SRV/scim/v2", group: "team", groups: `{"x":"` + strings.Repeat("a", directory.MaxResponse) + `"}`, want: directory.ErrFormat},
		"too many members":  {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[{"displayName":"team","members":[` + strings.Join(many, ",") + `]}]}`, want: directory.ErrFormat},
		"empty member id":   {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[{"displayName":"team","members":[{"value":""}]}]}`, want: directory.ErrFormat},
		"long member id":    {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[{"displayName":"team","members":[{"value":"` + strings.Repeat("u", 256) + `"}]}]}`, want: directory.ErrFormat},
		"unknown user":      {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[{"displayName":"team","members":[{"value":"nobody"}]}]}`, want: directory.ErrHTTP},
		"user without name": {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[{"displayName":"team","members":[{"value":"u9"}]}]}`, users: map[string]string{"u9": `{"id":"u9"}`}, want: directory.ErrFormat},
		"user name too long": {base: "SRV/scim/v2", group: "team", groups: `{"Resources":[{"displayName":"team","members":[{"value":"u9"}]}]}`,
			users: map[string]string{"u9": `{"userName":"` + strings.Repeat("n", 256) + `"}`}, want: directory.ErrFormat},
	} {
		t.Run(name, func(t *testing.T) {
			srv := fakeSCIM(t, c.groups, c.users)
			token := c.token
			if token == "" {
				token = "secret"
			}
			s := directory.SCIM{Base: strings.Replace(c.base, "SRV", srv.URL, 1), Token: token, HTTP: srv.Client()}
			if _, err := s.Members(ctx, c.group); !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
		})
	}
	// The default client does not follow redirects and does not trust the test certificate.
	srv := fakeSCIM(t, teamGroup, teamUsers)
	if _, err := (directory.SCIM{Base: srv.URL + "/scim/v2", Token: "secret"}).Members(ctx, "team"); !errors.Is(err, directory.ErrHTTP) {
		t.Fatal(err)
	}
	if _, err := (directory.SCIM{Base: "https://bad host", Token: "secret"}).Members(ctx, "team"); !errors.Is(err, directory.ErrConfig) {
		t.Fatal(err)
	}
}

func TestParseList(t *testing.T) {
	got, err := directory.ParseList([]byte("# team\nAlice\n\n  bob \nalice\n"))
	if err != nil || strings.Join(got, ",") != "alice,bob" {
		t.Fatal(got, err)
	}
	for name, in := range map[string]string{
		"long name":  strings.Repeat("a", directory.MaxName+1),
		"too many":   strings.Repeat("x\n", directory.MaxMembers+1),
		"long line":  strings.Repeat("a", 70_000),
		"many names": strings.Repeat("n\n", directory.MaxMembers) + "m\n",
	} {
		if _, err := directory.ParseList([]byte(in)); !errors.Is(err, directory.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
