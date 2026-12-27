package agentproxy

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/internal/agentclient"
)

// TestConfirmHeader (AG-27, PX-19): the proxy logs the code when it asks and names it in every answer that rests on
// the approval; an upstream cannot set the header.
func TestConfirmHeader(t *testing.T) {
	f := newFixture(t)
	f.up.header = http.Header{ConfirmHeader: {"forgejo=FAKE-CODE"}}
	auth := map[string]string{"Authorization": "token " + Placeholder("forgejo")}
	w := f.do("GET", "http://api.example.org/", auth)
	if len(f.ask.codes) != 1 {
		t.Fatalf("%d requests", len(f.ask.codes))
	}
	code := f.ask.codes[0]
	if got := w.Header().Values(ConfirmHeader); !reflect.DeepEqual(got, []string{"forgejo=" + code}) || w.Code != 201 {
		t.Fatalf("header %q, status %d", got, w.Code)
	}
	if l := f.logs.String(); !strings.Contains(l, "msg=\"approval requested\" handle=forgejo hosts=\"[api.example.org git.example.org:8443]\" confirm="+code) {
		t.Fatalf("log: %s", l)
	}
	// Within the window the answer names the code of the approval it uses, without asking again.
	f.up.header = nil
	if w := f.do("GET", "http://api.example.org/", auth); w.Header().Get(ConfirmHeader) != "forgejo="+code ||
		f.ask.count() != 1 {
		t.Fatalf("within the window: %q", w.Header().Get(ConfirmHeader))
	}
	// No placeholder, no approval: no code.
	if w := f.do("GET", "http://api.example.org/", nil); len(w.Header().Values(ConfirmHeader)) != 0 {
		t.Fatalf("without a placeholder: %q", w.Header().Values(ConfirmHeader))
	}
	// Two handles: one code each, in handle order; a request outside the rules is refused with the codes.
	g := newFixture(t)
	g.ask.allow = []items.AgentRule{{Methods: []string{"GET"}, Path: "/**"}}
	w = g.do("POST", "http://api.example.org/", map[string]string{"Authorization": "token " + Placeholder("forgejo"),
		"Private-Token": Placeholder("forgejo")})
	if w.Code != http.StatusForbidden || w.Header().Get(ConfirmHeader) != "forgejo="+g.ask.codes[0] {
		t.Fatalf("outside the rules: %d %q", w.Code, w.Header().Values(ConfirmHeader))
	}
}

func TestConfirmTwoHandles(t *testing.T) { // PX-19: one "handle=code" per approval used
	f := newFixture(t)
	p, err := New(Config{Token: proxyPass, Ask: f.ask.ask, Confirm: f.ask.confirm, Upstream: f.up, Now: func() time.Time { return f.now },
		Secrets: []Secret{
			{Handle: "b", Hosts: []string{"api.example.org"}, Headers: []string{"Authorization"}},
			{Handle: "a", Hosts: []string{"api.example.org"}, Headers: []string{"Private-Token"}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	f.p = p
	w := f.do("GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("b"),
		"Private-Token": Placeholder("a")})
	want := []string{"a=" + f.ask.codes[0], "b=" + f.ask.codes[1]}
	if got := w.Header().Values(ConfirmHeader); !reflect.DeepEqual(got, want) || f.ask.codes[0] == f.ask.codes[1] {
		t.Fatalf("header %q, want %q", got, want)
	}
}

func TestConfirmFailures(t *testing.T) { // PX-19: denial, TOTP and timeout name the code; other failures do not
	for name, tc := range map[string]struct {
		err      error
		unstored bool
		status   int
		named    bool
	}{
		"denied":   {agent.ErrDenied, false, 403, true},
		"totp":     {agent.ErrTOTPMode, false, 403, true},
		"timeout":  {agentclient.ErrTimeout, false, 504, true},
		"forged":   {agent.ErrMalformed, false, 502, false},
		"restart":  {agentclient.ErrBrokerRestarted, false, 502, false},
		"unstored": {agentclient.ErrTimeout, true, 504, false},
	} {
		f := newFixture(t)
		f.ask.err, f.ask.unstored = tc.err, tc.unstored
		w := f.do("GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("forgejo")})
		if got := strings.Contains(w.Body.String(), "ask again"); got != (name == "restart") {
			t.Errorf("%s: %s", name, w.Body)
		}
		var want []string
		if tc.named {
			want = []string{"forgejo=" + f.ask.codes[0]}
		}
		if got := w.Header().Values(ConfirmHeader); w.Code != tc.status || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %d %q", name, w.Code, got)
		}
		if strings.Contains(f.logs.String(), "approval requested") == tc.unstored {
			t.Errorf("%s: log %s", name, f.logs)
		}
		if len(f.p.grants) != 0 {
			t.Errorf("%s: a failed approval left a grant", name)
		}
	}
}

func TestSSHConfirm(t *testing.T) { // PX-19: the SSH endpoint's JSON names the code in 200, 403 and 504
	post := func(f *fixture) *httptest.ResponseRecorder {
		return f.do(http.MethodPost, sshURL("handle=web&host=web-01.example.org"), nil)
	}
	f, _ := newSSHFixture(t)
	w := post(f)
	var ok sshAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ok); err != nil || w.Code != 200 || ok.Confirm != f.ask.codes[0] ||
		w.Header().Get(ConfirmHeader) != "web="+ok.Confirm {
		t.Fatalf("approved: %d %s %q", w.Code, w.Body, w.Header().Get(ConfirmHeader))
	}
	for name, tc := range map[string]struct {
		err      error
		unstored bool
		status   int
		json     bool
	}{
		"denied":                  {agent.ErrDenied, false, 403, true},
		"timeout":                 {agentclient.ErrTimeout, false, 504, true},
		"forged":                  {errors.New("broken token"), false, 502, false},
		"unstored":                {agentclient.ErrTimeout, true, 504, false},
		"unstored, other failure": {errors.New("owner log unreachable"), true, 502, false},
	} {
		f, _ := newSSHFixture(t)
		f.ask.err, f.ask.unstored = tc.err, tc.unstored
		w := post(f)
		var got sshRefusal
		jerr := json.Unmarshal(w.Body.Bytes(), &got)
		if w.Code != tc.status || (jerr == nil) != tc.json {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
			continue
		}
		if !tc.json {
			if w.Header().Get(ConfirmHeader) != "" {
				t.Errorf("%s: header %q", name, w.Header().Get(ConfirmHeader))
			}
			continue
		}
		if got.Confirm != f.ask.codes[0] || got.Error == "" || w.Header().Get(ConfirmHeader) != "web="+got.Confirm ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s: %+v %v", name, got, w.Header())
		}
	}
}
