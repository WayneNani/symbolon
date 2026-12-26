package tokens

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The parsers name the first reason of a refusal: these tests pin the reason, so that a check that is skipped
// cannot hide behind a later one that refuses the same input with the same sentinel.

// reason fails the test unless err is ErrResponse with a message that contains want.
func reason(t *testing.T, input string, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrResponse) {
		t.Errorf("%.60s: %v, want ErrResponse", input, err)
		return
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("%.60s: %q, want reason %q", input, err.Error(), want)
	}
}

func TestErrorText(t *testing.T) {
	for e, want := range map[Error]string{
		ErrConfig:   "tokens: invalid configuration",
		ErrUpstream: "tokens: upstream failure",
		ErrResponse: "tokens: invalid response",
	} {
		if e.Error() != want {
			t.Errorf("%q", e.Error())
		}
	}
}

func TestMemberReasons(t *testing.T) {
	m, err := object([]byte(`{"n":null,"i":1}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = stringMember(m, "x")
	reason(t, "string missing", err, `member "x" missing`)
	_, err = stringMember(m, "n")
	reason(t, "string null", err, `member "n" is null`)
	_, err = stringMember(m, "i")
	reason(t, "string number", err, `member "i" is not a string`)
	_, err = positiveMember(m, "x")
	reason(t, "int missing", err, `member "x" missing`)
	_, err = positiveMember(m, "n")
	reason(t, "int null", err, `member "n" is not an integer`)
	_, err = objectMember(m, "x")
	reason(t, "object missing", err, `member "x" missing`)
	_, err = objectMember(m, "n")
	reason(t, "object null", err, `member "n" is null`)
	_, err = objectMember(m, "i")
	reason(t, "object number", err, `member "i" is not an object`)
	_, err = arrayMember(m, "x", 1)
	reason(t, "array missing", err, `member "x" missing`)
	_, err = arrayMember(m, "n", 1)
	reason(t, "array null", err, `member "n" is null`)
	_, err = arrayMember(m, "i", 1)
	reason(t, "array number", err, `member "i" is not an array`)
}

// TestNewParserReasons: the reasons of the Proxmox VE and Cloudflare parsers.
func TestNewParserReasons(t *testing.T) {
	const id = `"id":"0123456789abcdef0123456789abcdef"`
	name := "symbolon-broker-0123456789abcdef-1765533660"
	end := time.Unix(1765533660, 0)
	tok := `"value":"` + strings.Repeat("v", 40) + `"`
	for _, tc := range []struct {
		parser string
		in     string
		want   string
	}{
		{"ticket", `[]`, "not a JSON object"},
		{"ticket", `{}`, `member "data" missing`},
		{"ticket", `{"data":{"CSRFPreventionToken":"c"}}`, `member "ticket" missing`},
		{"ticket", `{"data":{"ticket":"PVE:x;"}}`, "ticket is not a PVE ticket"},
		{"ticket", `{"data":{"ticket":"PVE:x"}}`, `member "CSRFPreventionToken" missing`},
		{"ticket", `{"data":{"ticket":"PVE:x","CSRFPreventionToken":""}}`, "CSRFPreventionToken is not 1…1024"},
		{"ticket", `{"data":{"ticket":"PVE:x","NeedTFA":0}}`, "the user needs a second factor"},
		{"pvetoken", `[]`, "not a JSON object"},
		{"pvetoken", `{"data":1}`, `member "data" is not an object`},
		{"pvetoken", `{"data":{"value":"x"}}`, `member "full-tokenid" missing`},
		{"pvetoken", `{"data":{"full-tokenid":"u@pve!x"}}`, "full-tokenid is not the token created"},
		{"pvetoken", `{"data":{"full-tokenid":"u@pve!sb"}}`, `member "value" missing`},
		{"pvetoken", `{"data":{"full-tokenid":"u@pve!sb","value":"x"}}`, "value is not a UUID"},
		{"pvelist", `[]`, "not a JSON object"},
		{"pvelist", `{"data":{}}`, `member "data" is not an array`},
		{"pvelist", `{"data":[1]}`, "not a JSON object"},
		{"pvelist", `{"data":[{}]}`, `member "tokenid" missing`},
		{"cftoken", `[]`, "not a JSON object"},
		{"cftoken", `{"success":{}}`, "success is not true"},
		{"cftoken", `{"success":true}`, `member "result" missing`},
		{"cftoken", `{"success":true,"result":[]}`, "not a JSON object"},
		{"cftoken", `{"success":true,"result":{}}`, `member "id" missing`},
		{"cftoken", `{"success":true,"result":{"id":"x"}}`, "id is not 32 hex digits"},
		{"cftoken", `{"success":true,"result":{` + id + `}}`, "name is not the token created"},
		{"cftoken", `{"success":true,"result":{` + id + `,"name":"` + name + `"}}`, `member "expires_on" missing`},
		{"cftoken", `{"success":true,"result":{` + id + `,"name":"` + name + `","expires_on":"x"}}`,
			"expires_on is not RFC 3339"},
		{"cftoken", `{"success":true,"result":{` + id + `,"name":"` + name + `","expires_on":"2025-12-12T10:01:01Z"}}`,
			"expires_on is not the end requested"},
		{"cftoken", `{"success":true,"result":{` + id + `,"name":"` + name + `","expires_on":"2025-12-12T10:01:00Z"}}`,
			`member "value" missing`},
		{"cftoken", `{"success":true,"result":{` + id + `,"name":"` + name + `","expires_on":"2025-12-12T10:01:00Z",` +
			`"value":"x"}}`, "value is not a bearer token"},
		{"cftoken", `{"success":true,"result":{` + id + `,"name":"` + name + `","expires_on":"2025-12-12T10:01:00Z",` +
			tok + `}}`, ""},
		{"cflist", `[]`, "not a JSON object"},
		{"cflist", `{"success":false}`, "success is not true"},
		{"cflist", `{"success":true,"result":{}}`, `member "result" is not an array`},
		{"cflist", `{"success":true,"result":[[]]}`, "not a JSON object"},
		{"cflist", `{"success":true,"result":[{"name":"x"}]}`, `member "id" missing`},
		{"cflist", `{"success":true,"result":[{` + id + `}]}`, `member "name" missing`},
	} {
		var err error
		switch tc.parser {
		case "ticket":
			_, err = parseProxmoxTicket([]byte(tc.in))
		case "pvetoken":
			_, err = parseProxmoxToken([]byte(tc.in), "u@pve!sb")
		case "pvelist":
			_, err = parseProxmoxList([]byte(tc.in))
		case "cftoken":
			_, _, err = parseCloudflareToken([]byte(tc.in), name, end)
		default:
			_, err = parseCloudflareList([]byte(tc.in))
		}
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.in, err)
			}
			continue
		}
		reason(t, tc.parser+" "+tc.in, err, tc.want)
	}
}

func TestParserReasons(t *testing.T) {
	future := `"2026-12-12T11:00:00Z"`
	for _, tc := range []struct {
		parser string
		in     string
		want   string
	}{
		{"forgejo", `[]`, "not a JSON object"},
		{"forgejo", `null`, "JSON null instead of an object"},
		{"forgejo", `{"id":1,`, "not a JSON object"},
		{"forgejo", `{"sha1":"x"}`, `member "id" missing`},
		{"forgejo", `{"id":1}`, `member "sha1" missing`},
		{"forgejo", `{"id":1,"sha1":"0123456789abcdef0123456789abcdef012345678"}`, "sha1 is not 40 hex digits"},
		{"list", `{}`, "not a JSON array"},
		{"list", `[[]]`, "not a JSON object"},
		{"list", `[{"name":"x"}]`, `member "id" missing`},
		{"list", `[{"id":1}]`, `member "name" missing`},
		{"github", `[]`, "not a JSON object"},
		{"github", `{"expires_at":` + future + `}`, `member "token" missing`},
		{"github", `{"token":""}`, "token is not 1…255 visible ASCII bytes"},
		{"github", `{"token":"a"}`, `member "expires_at" missing`},
		{"github", `{"token":"a","expires_at":""}`, "expires_at is not RFC 3339"},
		{"github", `{"token":"a","expires_at":"2026-12-12T10:00:00Z"}`, "expires_at is not in the future"},
		{"oauth2", `[]`, "not a JSON object"},
		{"oauth2", `{"token_type":"bearer","expires_in":1}`, `member "access_token" missing`},
		{"oauth2", `{"access_token":"","token_type":"bearer","expires_in":1}`, "access_token is not 1…8192 visible ASCII"},
		{"oauth2", `{"access_token":"a","expires_in":1}`, `member "token_type" missing`},
		{"oauth2", `{"access_token":"a","token_type":"","expires_in":1}`, "token_type is not bearer"},
		{"oauth2", `{"access_token":"a","token_type":"bearer"}`, `member "expires_in" missing`},
		{"oauth2", `{"access_token":"a","token_type":"bearer","expires_in":0}`, `member "expires_in" is not positive`},
	} {
		var err error
		switch tc.parser {
		case "forgejo":
			_, err = parseForgejoToken([]byte(tc.in))
		case "list":
			_, err = parseForgejoList([]byte(tc.in))
		case "github":
			_, _, err = parseGitHubToken([]byte(tc.in), now)
		default:
			_, err = parseOAuth2Token([]byte(tc.in), "")
		}
		reason(t, tc.parser+" "+tc.in, err, tc.want)
	}
}

func TestReadJSONReason(t *testing.T) {
	for ctype, want := range map[string]string{
		"":                       "no valid content type",
		"application/javascript": `content type "application/javascript" is not application/json`,
		"text/json":              `content type "text/json" is not application/json`,
	} {
		resp := &http.Response{Header: http.Header{"Content-Type": {ctype}}, Body: io.NopCloser(strings.NewReader("{}"))}
		_, err := readJSON(resp)
		reason(t, ctype, err, want)
	}
}

// closeBody records whether a response body was closed.
type closeBody struct {
	io.Reader
	closed bool
}

func (c *closeBody) Close() error {
	c.closed = true
	return nil
}

// roundTrip is a transport that answers every request with one response.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestBodiesClosed: every response body is closed, on success and on refusal.
func TestBodiesClosed(t *testing.T) {
	for _, status := range []int{200, 201, 204, 404, 500} {
		var bodies []*closeBody
		c := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			b := &closeBody{Reader: strings.NewReader(`[]`)}
			bodies = append(bodies, b)
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
				Body: b, Request: r}, nil
		})}
		_, _ = call(c, newRequest(context.Background(), http.MethodGet, "https://example.org", nil, ""), 200)
		f := &Forgejo{URL: "https://example.org", User: "u", Password: "p", Scopes: []string{"all"}, Client: c}
		_, _ = f.delete(context.Background(), 1)
		cf := &Cloudflare{API: "https://example.org", Token: "t", Policies: cfPolicies(), Client: c}
		_, _ = cf.delete(context.Background(), "x")
		if len(bodies) != 3 {
			t.Fatalf("%d responses", len(bodies))
		}
		for i, b := range bodies {
			if !b.closed {
				t.Errorf("status %d: body %d not closed", status, i)
			}
		}
	}
}

func TestNewRequestPanicValue(t *testing.T) {
	defer func() {
		r := recover()
		if !strings.Contains(fmt.Sprint(r), "tokens: invariant") {
			t.Fatalf("panic %v", r)
		}
	}()
	var ctx context.Context
	newRequest(ctx, http.MethodGet, "https://example.org", nil, "")
}

func TestLoopbackNames(t *testing.T) {
	for _, h := range []string{"myhost", "localhost.example.org", "zz", "localhosu", ""} {
		if loopback(h) {
			t.Errorf("%q is loopback", h)
		}
	}
}

// TestCountLimits: the limits on the number of repositories, permissions and scopes hold for valid entries.
func TestCountLimits(t *testing.T) {
	names := func(n int, prefix string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%s%c%c", prefix, 'a'+i/26, 'a'+i%26)
		}
		return out
	}
	perms := func(n int) map[string]string {
		m := map[string]string{}
		for _, k := range names(n, "p") {
			m[k] = "read"
		}
		return m
	}
	isErr(t, checkRepositories(names(101, "r")), ErrConfig)
	if checkRepositories(names(100, "r")) != nil {
		t.Fatal("100 repositories")
	}
	isErr(t, checkPermissions(perms(65)), ErrConfig)
	if checkPermissions(perms(64)) != nil {
		t.Fatal("64 permissions")
	}
	isErr(t, checkScopes(names(33, "s")), ErrConfig)
	if checkScopes(names(32, "s")) != nil {
		t.Fatal("32 scopes")
	}
	isErr(t, forgejoScopes(names(17, "read:")), ErrConfig)
	if forgejoScopes(names(16, "read:")) != nil {
		t.Fatal("16 scopes")
	}
}

func TestParseForgejoNameWithoutPrefix(t *testing.T) {
	for _, name := range []string{"0123456789abcdef-5", "aaaaaaaaaaaaaaaa-1", "symbolon-broker0123456789abcdef-1"} {
		if _, ok := parseNamed(name, brokerPrefix); ok {
			t.Errorf("%q accepted", name)
		}
	}
}
