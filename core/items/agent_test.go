package items

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func testAgentRecord() *AgentRecord {
	return &AgentRecord{ID: ID{7}, Kid: make([]byte, 32), Secrets: []AgentSecret{
		{Handle: "forgejo", Item: ID{1}, Field: "token", Hosts: []string{"api.example.org", "git.example.org:8443"}},
		{Handle: "pypi", Item: ID{2}, Hosts: []string{"upload.example.org"}, Plain: true, Window: 60},
	}}
}

func TestAgentItemSchema(t *testing.T) { // AG-2, AG-4, IT-11
	ok := &Plain{Type: TypeAgent, Title: "claude-ci", Agent: testAgentRecord(), Notes: "n", Tags: []string{"ai"}}
	b, err := ok.encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlain(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Agent.Secrets[1].Window != 60 || !got.Agent.Secrets[1].Plain || got.Agent.ID != (ID{7}) {
		t.Fatalf("round trip: %+v", got.Agent.Secrets)
	}
	for name, p := range map[string]*Plain{
		"no title":         {Type: TypeAgent, Agent: testAgentRecord()},
		"no record":        {Type: TypeAgent, Title: "a"},
		"fields":           {Type: TypeAgent, Title: "a", Agent: testAgentRecord(), Fields: []Field{{Kind: KindText, Value: "x"}}},
		"urls":             {Type: TypeAgent, Title: "a", Agent: testAgentRecord(), URLs: []string{"https://x"}},
		"record in a note": {Type: TypeNote, Title: "a", Agent: testAgentRecord()},
	} {
		if _, err := p.encode(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An unknown type with a record passes the generic checks only if the record itself is valid.
	bad := testAgentRecord()
	bad.Kid = nil
	if _, err := (&Plain{Type: "future", Agent: bad}).encode(); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid record in unknown type: %v", err)
	}
	if _, err := (&Plain{Type: "future", Agent: testAgentRecord()}).encode(); err != nil {
		t.Errorf("unknown type: %v", err)
	}
}

func TestAgentRecordChecks(t *testing.T) { // AG-2
	cases := []struct {
		name string
		mod  func(r *AgentRecord)
		ok   bool
	}{
		{"valid", func(*AgentRecord) {}, true},
		{"short kid", func(r *AgentRecord) { r.Kid = r.Kid[:31] }, false},
		{"long kid", func(r *AgentRecord) { r.Kid = make([]byte, 33) }, false},
		{"no secrets", func(r *AgentRecord) { r.Secrets = nil }, false},
		{"too many secrets", func(r *AgentRecord) {
			r.Secrets = nil
			for i := range MaxAgentSecrets + 1 {
				r.Secrets = append(r.Secrets, AgentSecret{Handle: fmt.Sprintf("h%02d", i), Hosts: []string{"a.b"}})
			}
		}, false},
		{"max secrets", func(r *AgentRecord) {
			r.Secrets = nil
			for i := range MaxAgentSecrets {
				r.Secrets = append(r.Secrets, AgentSecret{Handle: fmt.Sprintf("h%02d", i), Hosts: []string{"a.b"}})
			}
		}, true},
		{"unsorted", func(r *AgentRecord) { r.Secrets[0], r.Secrets[1] = r.Secrets[1], r.Secrets[0] }, false},
		{"duplicate handle", func(r *AgentRecord) { r.Secrets[1].Handle = r.Secrets[0].Handle }, false},
		{"bad handle", func(r *AgentRecord) { r.Secrets[0].Handle = "Forgejo" }, false},
		{"bad field", func(r *AgentRecord) { r.Secrets[0].Field = strings.Repeat("x", MaxFieldLabel+1) }, false},
		{"window too long", func(r *AgentRecord) { r.Secrets[0].Window = MaxAgentWindow + 1 }, false},
		{"window max", func(r *AgentRecord) { r.Secrets[0].Window = MaxAgentWindow }, true},
		{"plain window max", func(r *AgentRecord) {
			r.Secrets[0].Plain, r.Secrets[0].Window = true, MaxAgentWindowShort
		}, true},
		{"plain window too long", func(r *AgentRecord) {
			r.Secrets[0].Plain, r.Secrets[0].Window = true, MaxAgentWindowShort+1
		}, false},
		{"broker window max", func(r *AgentRecord) {
			r.Secrets[0] = AgentSecret{Handle: "a", Hosts: []string{"a.org"}, Window: MaxAgentWindowShort,
				Broker: &AgentBroker{Kid: make([]byte, 32), Role: "ci"}}
		}, true},
		{"broker window too long", func(r *AgentRecord) {
			r.Secrets[0] = AgentSecret{Handle: "a", Hosts: []string{"a.org"}, Window: MaxAgentWindowShort + 1,
				Broker: &AgentBroker{Kid: make([]byte, 32), Role: "ci"}}
		}, false},
		{"no hosts", func(r *AgentRecord) { r.Secrets[0].Hosts = nil }, false},
		{"too many hosts", func(r *AgentRecord) {
			r.Secrets[0].Hosts = nil
			for i := range MaxAgentHosts + 1 {
				r.Secrets[0].Hosts = append(r.Secrets[0].Hosts, "h"+strings.Repeat("a", i)+".org")
			}
		}, false},
		{"max hosts", func(r *AgentRecord) {
			r.Secrets[0].Hosts = nil
			for i := range MaxAgentHosts {
				r.Secrets[0].Hosts = append(r.Secrets[0].Hosts, "h"+strings.Repeat("a", i)+".org")
			}
		}, true},
		{"bad host", func(r *AgentRecord) { r.Secrets[0].Hosts = []string{"localhost"} }, false},
		{"unsorted hosts", func(r *AgentRecord) { r.Secrets[0].Hosts = []string{"b.org", "a.org"} }, false},
		{"duplicate hosts", func(r *AgentRecord) { r.Secrets[0].Hosts = []string{"a.org", "a.org"} }, false},
	}
	for _, tc := range cases {
		r := testAgentRecord()
		tc.mod(r)
		if got := r.ok(); got != tc.ok {
			t.Errorf("%s: ok = %v", tc.name, got)
		}
	}
	var none *AgentRecord
	if !none.ok() {
		t.Error("absent record rejected")
	}
}

func TestValidAgentHandle(t *testing.T) {
	for h, want := range map[string]bool{
		"a": true, "0": true, "z": true, "az09": true, "forgejo-token_2": true, strings.Repeat("a", MaxAgentHandle): true,
		"": false, strings.Repeat("a", MaxAgentHandle+1): false, "-a": false, "_a": false, "A": false, "aB": false,
		"a.b": false, "a/b": false, "a b": false, "a:": false, "a{": false, "a`": false, "é": false,
	} {
		if got := ValidAgentHandle(h); got != want {
			t.Errorf("%q: %v", h, got)
		}
	}
}

func TestValidAgentHost(t *testing.T) { // AG-3
	long := strings.Repeat("a", 63)
	name253 := long + "." + long + "." + long + "." + strings.Repeat("a", 61) // 253 bytes
	for h, want := range map[string]bool{
		"api.example.org": true, "a.b": true, "x-1.example.org:8443": true, "a.b:1": true, "a.b:65535": true,
		"xn--bcher-kva.example": true, long + ".org": true, name253: true, name253 + ":8443": true,
		"": false, "localhost": false, "a.b:443": false, "a.b:0": false, "a.b:08443": false, "a.b:65536": false,
		"a.b:": false, "a.b:x1": false, ":80": false, "a.b:80:80": false, "API.example.org": false,
		"a..b": false, ".a.b": false, "a.b.": false, "-a.b": false, "a-.b": false, long + "a.org": false,
		name253 + "a": false, name253 + "a:1": false, "1.2.3.4": false, "a.b_c": false, "*.a.b": false, "[::1]": false,
		strings.Repeat("a", MaxAgentHost+7): false,
	} {
		if got := ValidAgentHost(h); got != want {
			t.Errorf("%q: %v", h, got)
		}
	}
	if ValidAgentHost("a.10") || ValidAgentHost("a.90") || ValidAgentHost("a.b:+5") || ValidAgentHost("a.b:-1") {
		t.Error("digit labels and signed ports")
	}
	if !ValidAgentHost("a.1b") || !ValidAgentHost("a.1-2") || ValidAgentHost("a.12") || ValidAgentHost("a.b:1x") || ValidAgentHost("a.b:1-") {
		t.Error("digit labels")
	}
}

func TestAgentRecordHelpers(t *testing.T) { // AG-5, AG-6
	r := testAgentRecord()
	if s, ok := r.Secret("pypi"); !ok || s.MaxWindow() != 60 || !s.AllowsHost("upload.example.org") ||
		s.AllowsHost("api.example.org") {
		t.Fatalf("pypi: %+v %v", s, ok)
	}
	if s, _ := r.Secret("forgejo"); s.MaxWindow() != DefaultAgentWindow {
		t.Fatal("default window")
	}
	if _, ok := r.Secret("none"); ok {
		t.Fatal("unknown handle")
	}
	if r.Expired(1 << 40) {
		t.Fatal("no expiry")
	}
	r.Expires = 100
	if r.Expired(99) || !r.Expired(100) || !r.Expired(101) {
		t.Fatal("expiry")
	}
	p := &Plain{Type: TypeAgent, Title: "a", Agent: testAgentRecord()}
	if got, ok := p.AgentFor(ID{7}); !ok || got != p.Agent {
		t.Fatal("agent for")
	}
	if _, ok := p.AgentFor(ID{8}); ok {
		t.Fatal("other machine")
	}
	if _, ok := (&Plain{Type: TypeNote, Agent: testAgentRecord()}).AgentFor(ID{7}); ok {
		t.Fatal("note")
	}
	if _, ok := (&Plain{Type: TypeAgent}).AgentFor(ID{7}); ok {
		t.Fatal("no record")
	}
	p.Trashed = 1
	if _, ok := p.AgentFor(ID{7}); ok {
		t.Fatal("trashed")
	}
}

func TestAgentRules(t *testing.T) { // AG-16
	get := []string{"GET"}
	rules := func(r ...AgentRule) []AgentRule { return r }
	many := func(n int) []AgentRule {
		var out []AgentRule
		for i := range n {
			out = append(out, AgentRule{Methods: get, Path: fmt.Sprintf("/r%02d", i)})
		}
		return out
	}
	cases := []struct {
		name  string
		rules []AgentRule
		ok    bool
	}{
		{"none", nil, true},
		{"all methods", rules(AgentRule{Methods: AgentMethods, Path: "/**"}), true},
		{"sorted paths", rules(AgentRule{Methods: get, Path: "/a"}, AgentRule{Methods: get, Path: "/b"}), true},
		{"unsorted paths", rules(AgentRule{Methods: get, Path: "/b"}, AgentRule{Methods: get, Path: "/a"}), false},
		{"duplicate path", rules(AgentRule{Methods: get, Path: "/a"}, AgentRule{Methods: []string{"POST"}, Path: "/a"}), false},
		{"max rules", many(MaxAgentRules), true},
		{"too many rules", many(MaxAgentRules + 1), false},
		{"no methods", rules(AgentRule{Path: "/a"}), false},
		{"unknown method", rules(AgentRule{Methods: []string{"TRACE"}, Path: "/a"}), false},
		{"lowercase method", rules(AgentRule{Methods: []string{"get"}, Path: "/a"}), false},
		{"unsorted methods", rules(AgentRule{Methods: []string{"POST", "GET"}, Path: "/a"}), false},
		{"duplicate method", rules(AgentRule{Methods: []string{"GET", "GET"}, Path: "/a"}), false},
		{"bad path", rules(AgentRule{Methods: get, Path: "a"}), false},
	}
	for _, c := range cases {
		if got := ValidAgentRules(c.rules); got != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	rec := testAgentRecord()
	rec.Secrets[0].Allow = rules(AgentRule{Methods: get, Path: "a"})
	if (&Plain{Type: TypeAgent, Title: "a", Agent: rec}).Agent.ok() {
		t.Fatal("record with an invalid rule accepted")
	}
	rec.Secrets[0].Allow = rules(AgentRule{Methods: []string{"GET", "HEAD"}, Path: "/api/v1/repos/*/issues/**"})
	p := &Plain{Type: TypeAgent, Title: "a", Agent: rec}
	b, err := p.encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlain(b)
	if err != nil || got.Agent.Secrets[0].Allow[0].Path != "/api/v1/repos/*/issues/**" {
		t.Fatalf("round trip: %v", err)
	}
}

func TestValidAgentPattern(t *testing.T) { // AG-16
	for p, ok := range map[string]bool{
		"/":                         true,
		"/**":                       true,
		"/a/b/":                     true,
		"/a/*/c":                    true,
		"/a/**":                     true,
		"/v1/projects/p:get@x+y,z=": true,
		"/A-Z_0.9~":                 true,
		"/" + strings.Repeat("a", MaxAgentPath-1): true,
		"/" + strings.Repeat("a", MaxAgentPath):   false,
		"":                                        false,
		"a":                                       false,
		"//":                                      false, // empty segment not last
		"/a//b":                                   false,
		"/**/a":                                   false, // "**" not last
		"/a*":                                     false,
		"/a/./b":                                  false,
		"/a/../b":                                 false,
		"/..":                                     false,
		"/.":                                      false,
		"/a%2fb":                                  false,
		"/a;b":                                    false,
		"/a b":                                    false,
		"/a\\b":                                   false,
		"/ä":                                      false,
		"/a?b":                                    false,
		"/a#b":                                    false,
		"/[a]":                                    false,
		"/a/b*c/d":                                false,
	} {
		if got := ValidAgentPattern(p); got != ok {
			t.Errorf("%q: %v", p, got)
		}
	}
	for c := range 256 {
		want := strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:@+,=", rune(c))
		if c >= 0x80 {
			want = false
		}
		if got := pathLiteralByte(byte(c)); got != want {
			t.Errorf("byte %#x: %v", c, got)
		}
	}
}

func TestAgentBroker(t *testing.T) { // AG-17
	broker := func() *AgentRecord {
		r := testAgentRecord()
		r.Secrets[0].Item, r.Secrets[0].Field = ID{}, ""
		r.Secrets[0].Broker = &AgentBroker{Machine: ID{9}, Kid: make([]byte, 32), Role: "forgejo-ci"}
		return r
	}
	cases := []struct {
		name string
		mod  func(b *AgentSecret)
		ok   bool
	}{
		{"valid", func(*AgentSecret) {}, true},
		{"plain", func(s *AgentSecret) { s.Plain = true }, true},
		{"short kid", func(s *AgentSecret) { s.Broker.Kid = s.Broker.Kid[:31] }, false},
		{"long kid", func(s *AgentSecret) { s.Broker.Kid = make([]byte, 33) }, false},
		{"no role", func(s *AgentSecret) { s.Broker.Role = "" }, false},
		{"bad role", func(s *AgentSecret) { s.Broker.Role = "Forgejo" }, false},
		{"item", func(s *AgentSecret) { s.Item = ID{1} }, false},
		{"field", func(s *AgentSecret) { s.Field = "token" }, false},
		{"ssh", func(s *AgentSecret) { s.Broker.SSH = true }, true},
		{"ssh with rules", func(s *AgentSecret) { s.Broker.SSH = true; s.Allow = testRules() }, false},
		{"rules without ssh", func(s *AgentSecret) { s.Allow = testRules() }, true},
		{"ssh with field", func(s *AgentSecret) { s.Broker.SSH = true; s.Field = "token" }, false},
	}
	for _, c := range cases {
		r := broker()
		c.mod(&r.Secrets[0])
		if got := r.ok(); got != c.ok {
			t.Errorf("%s: ok = %v", c.name, got)
		}
	}
	p := &Plain{Type: TypeAgent, Title: "a", Agent: broker()}
	b, err := p.encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlain(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Agent.Secrets[0].Broker.Role != "forgejo-ci" || got.Agent.Secrets[1].Broker != nil {
		t.Fatalf("round trip: %+v", got.Agent.Secrets)
	}
	// ssh: true round-trips; absent is false, and SSH() is false without a broker.
	p.Agent.Secrets[0].Broker.SSH = true
	b, err = p.encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err = ParsePlain(b); err != nil || !got.Agent.Secrets[0].SSH() || got.Agent.Secrets[1].SSH() {
		t.Fatalf("ssh round trip: %v", err)
	}
	if (&AgentSecret{Broker: &AgentBroker{}}).SSH() {
		t.Fatal("ssh without the flag")
	}
}

func TestValidBrokerRole(t *testing.T) { // BR-13
	for r, want := range map[string]bool{
		"a": true, "0": true, "forgejo-ci": true, "a" + strings.Repeat("-", 62): true,
		"": false, "-a": false, "a_b": false, "A": false, "a" + strings.Repeat("b", 63): false, "a.b": false,
		"a/": false, "a:": false, "a`": false, "a{": false, "z9-": true, "a,": false, "a+": false, "a\t": false,
	} {
		if got := ValidBrokerRole(r); got != want {
			t.Errorf("%q: %v", r, got)
		}
	}
}

// testRules is one valid allow rule.
func testRules() []AgentRule { return []AgentRule{{Methods: []string{"GET"}, Path: "/a"}} }

func TestAgentTOTP(t *testing.T) { // AG-23
	totp := func() *AgentRecord {
		r := testAgentRecord()
		r.Secrets[0].Field, r.Secrets[0].Plain, r.Secrets[0].TOTP = "", true, true
		return r
	}
	cases := []struct {
		name string
		mod  func(s *AgentSecret)
		ok   bool
	}{
		{"valid", func(*AgentSecret) {}, true},
		{"window", func(s *AgentSecret) { s.Window = 30 }, true},
		{"not plain", func(s *AgentSecret) { s.Plain = false }, false},
		{"field", func(s *AgentSecret) { s.Field = "token" }, false},
		{"rules", func(s *AgentSecret) { s.Allow = testRules() }, false},
		{"broker", func(s *AgentSecret) {
			s.Item, s.Broker = ID{}, &AgentBroker{Machine: ID{9}, Kid: make([]byte, 32), Role: "forgejo-ci"}
		}, false},
	}
	for _, c := range cases {
		r := totp()
		c.mod(&r.Secrets[0])
		if got := r.ok(); got != c.ok {
			t.Errorf("%s: ok = %v", c.name, got)
		}
	}
	// The broker condition on its own (brokerOK accepts no item with a broker, so the record test cannot isolate it).
	s := AgentSecret{TOTP: true, Plain: true, Broker: &AgentBroker{}}
	if s.totpOK() {
		t.Fatal("totp with a broker")
	}
	// totp: true round-trips; absent is false.
	p := &Plain{Type: TypeAgent, Title: "a", Agent: totp()}
	b, err := p.encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlain(b)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Agent.Secrets[0].TOTP || got.Agent.Secrets[1].TOTP {
		t.Fatalf("round trip: %+v", got.Agent.Secrets)
	}
}
