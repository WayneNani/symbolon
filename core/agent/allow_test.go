package agent

import (
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
)

func testRules() []items.AgentRule {
	return []items.AgentRule{
		{Methods: []string{"GET", "HEAD"}, Path: "/api/v1/repos/*/issues/**"},
		{Methods: []string{"POST"}, Path: "/api/v1/repos/me/x/issues/*/comments"},
		{Methods: []string{"GET"}, Path: "/api/v1/user/"},
		{Methods: []string{"GET"}, Path: "/files/*"},
		{Methods: []string{"GET"}, Path: "/v1/projects/p:getIamPolicy"},
	}
}

func TestPermits(t *testing.T) { // AG-16, PX-13
	rules := testRules()
	cases := []struct {
		method, path string
		ok           bool
	}{
		{"GET", "/api/v1/repos/me/issues", true}, // "**" matches zero segments
		{"GET", "/api/v1/repos/me/issues/", true},
		{"HEAD", "/api/v1/repos/me/issues/3/labels", true},
		{"DELETE", "/api/v1/repos/me/issues/3", false}, // method not named
		{"get", "/api/v1/repos/me/issues/3", false},    // methods compare byte for byte
		{"GET", "/api/v1/repos//issues/3", false},      // "*" never matches an empty segment ("//" is refused)
		{"GET", "/api/v1/repos/me/pulls/3", false},     // literal mismatch
		{"GET", "/api/v1/repos/me", false},             // too short for the pattern
		{"POST", "/api/v1/repos/me/x/issues/7/comments", true},
		{"POST", "/api/v1/repos/me/x/issues/7/comments/1", false}, // too long
		{"POST", "/api/v1/repos/me/x/issues/7", false},
		{"POST", "/api/v1/repos/me/x/issues//comments", false},
		{"POST", "/api/v1/repos/me/x/issues/", false}, // "*" never matches the empty last segment
		{"GET", "/api/v1/user/", true},                // trailing slash is significant
		{"GET", "/api/v1/user", false},
		{"GET", "/v1/projects/p:getIamPolicy", true},
		{"GET", "/api/v1/repos/%6de/issues", true}, // escapes are decoded before matching
		{"GET", "/api/v1/repos/me/issues/%2e%2e/%2e%2e/admin", false},
		{"GET", "/api/v1/repos/me/issues/../admin", false},
		{"GET", "/api/v1/repos/me/issues/./x", false},
		{"GET", "/api/v1/repos/me%2Fother/issues", false}, // an encoded "/"
		{"GET", "/api/v1/repos/me%5cother/issues", false}, // an encoded "\"
		{"GET", `/api/v1/repos/me\other/issues`, false},
		{"GET", "/api/v1/repos/me;x=1/issues", false},
		{"GET", "/api/v1/repos/me%253b/issues", false}, // "%" after decoding: a second decoding
		{"GET", "/api/v1/repos/me%00/issues", false},
		{"GET", "/api/v1/repos/me%7f/issues", false},
		{"GET", "/api/v1/repos/me%zz/issues", false},
		{"GET", "/api/v1/repos/me%2/issues", false},
		{"GET", "/api/v1/repos/me%", false},
		{"GET", "api/v1/repos/me/issues", false},         // not absolute
		{"GET", "/api/v1/repos/a!$&'()*+,/issues", true}, // sub-delimiters in a segment "*" matches
		{"GET", "/api/v1/repos/me/issues/%2e%2e", false}, // an invalid last segment
		{"GET", "/api/v1/repos/me/issues/%zz", false},    // an invalid escape in the last segment
		{"GET", "/api/v1/repos/me/issues/a%2Fb", false},  // an encoded "/" in the last segment
		{"GET", "/files/", false},                        // "*" never matches the empty last segment
		{"GET", "/files/a", true},
		{"GET", "/files/a%20b", true},  // a space is not a control character
		{"GET", "/files/%C3%A4", true}, // UTF-8 above DEL is allowed
		{"GET", "/files/a/b", false},
		{"GET", "/api/v1/repos/me/issues/a+b", true}, // "+" is not a space in a path
	}
	for _, c := range cases {
		if got := Permits(rules, c.method, c.path); got != c.ok {
			t.Errorf("%s %s: %v", c.method, c.path, got)
		}
	}
	if !Permits(nil, "DELETE", "/anything/../at/all") {
		t.Fatal("no rules must permit every request")
	}
	root := []items.AgentRule{{Methods: []string{"GET"}, Path: "/"}}
	if !Permits(root, "GET", "") || !Permits(root, "GET", "/") || Permits(root, "GET", "/x") {
		t.Fatal("root pattern")
	}
	all := []items.AgentRule{{Methods: []string{"GET"}, Path: "/**"}}
	if !Permits(all, "GET", "/a/b/c/") || !Permits(all, "GET", "/") || Permits(all, "GET", "/a//b") {
		t.Fatal("/** pattern")
	}
}

func TestDecisionCarriesRules(t *testing.T) { // AG-11, AG-16
	w := newWorld(t)
	w.record.Secrets[0].Allow = testRules()
	r := w.request(t)
	s, err := Check(w.record, r, t0)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Decide(w.d.Identity(), w.agent.Bundle(), r, s, true, []byte(testValue), w.d.Authority(), t0)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenDecision(w.agent, w.owner, r, env)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Allow) != len(testRules()) || d.Allow[1].Path != testRules()[1].Path {
		t.Fatalf("rules: %+v", d.Allow)
	}
	deny, err := Decide(w.d.Identity(), w.agent.Bundle(), r, s, false, nil, w.d.Authority(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := OpenDecision(w.agent, w.owner, r, deny); !errors.Is(err, ErrDenied) || d.Allow != nil {
		t.Fatalf("deny: %v", err)
	}
	ok := Decision{V: Version, HintKey: testHintKey, Decision: Approve, Value: []byte(testValue), Window: 300, Approver: w.d.Authority(),
		At: t0}
	for name, f := range map[string]func(d *Decision){
		"invalid rule":    func(d *Decision) { d.Allow = []items.AgentRule{{Methods: []string{"GET"}, Path: "x"}} },
		"deny with rules": func(d *Decision) { d.Decision, d.Value, d.Window, d.Allow = Deny, nil, 0, testRules() },
	} {
		d := ok
		f(&d)
		if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, must(cbor.Marshal(&d)))); !errors.Is(err,
			ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The largest decision (the largest value and the largest rule set) fits the padded payload (OI-242).
func TestLargestDecisionFits(t *testing.T) {
	var rules []items.AgentRule
	for i := range items.MaxAgentRules {
		p := "/" + strings.Repeat("a", items.MaxAgentPath-3) + string(rune('a'+i/26)) + string(rune('a'+i%26))
		rules = append(rules, items.AgentRule{Methods: items.AgentMethods, Path: p})
	}
	if !items.ValidAgentRules(rules) {
		t.Fatal("test rules invalid")
	}
	d := Decision{V: Version, HintKey: testHintKey, Decision: Approve, Value: make([]byte, MaxValue), Window: items.MaxAgentWindow,
		Allow: rules, Approver: [16]byte{1}, At: 1 << 62}
	if n := len(must(cbor.Marshal(&d))); n >= DecisionPayload {
		t.Fatalf("largest decision is %d bytes, payload %d", n, DecisionPayload)
	}
}
