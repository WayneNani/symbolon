package tokens

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePVE is the access API of Proxmox VE for one user: login with a ticket and the CSRF token, and the user's API
// tokens. Every request is checked; the overrides answer single requests.
type fakePVE struct {
	t        *testing.T
	user     string // the user id
	path     string // the user id as escaped in the path
	password string

	mu      sync.Mutex
	tokens  []string // token ids
	logins  int
	deletes []string
	created url.Values // the form of the last creation
	// Overrides.
	login  func(w http.ResponseWriter) bool
	create func(w http.ResponseWriter, id string) bool
	list   func(w http.ResponseWriter) bool
	del    func(w http.ResponseWriter, id string) bool
}

const (
	pveTicket = "PVE:agent%bot@pve:6757F5A0::c2lnbmF0dXJl+/="
	pveCSRF   = "6757F5A0:Y3NyZi10b2tlbg"
	pveSecret = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

func newFakePVE(t *testing.T) *fakePVE {
	return &fakePVE{t: t, user: "agent%bot@pve", path: "agent%25bot@pve", password: "pw:with&=chars"}
}

func (p *fakePVE) has(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.tokens, id)
}

func (p *fakePVE) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.t
	if r.Header.Get("User-Agent") != "symbolon-broker" {
		t.Errorf("user agent %q", r.Header.Get("User-Agent"))
	}
	if r.Method == http.MethodPost && r.URL.Path == "/pve/api2/json/access/ticket" {
		p.serveLogin(w, r)
		return
	}
	if r.Header.Get("Cookie") != "PVEAuthCookie="+pveTicket || r.Header.Get("CSRFPreventionToken") != pveCSRF {
		t.Errorf("session %q %q", r.Header.Get("Cookie"), r.Header.Get("CSRFPreventionToken"))
		reply(w, 401, `{"data":null}`)
		return
	}
	base := "/pve/api2/json/access/users/" + p.path + "/token"
	id, sub := strings.CutPrefix(r.URL.EscapedPath(), base+"/")
	switch {
	case r.Method == http.MethodPost && sub:
		p.serveCreate(w, r, id)
	case r.Method == http.MethodGet && r.URL.EscapedPath() == base:
		if p.list != nil && p.list(w) {
			return
		}
		var entries []string
		for _, tok := range p.tokens {
			entries = append(entries, fmt.Sprintf(`{"tokenid":%q,"privsep":0,"expire":1,"comment":"x"}`, tok))
		}
		reply(w, 200, `{"data":[`+strings.Join(entries, ",")+`]}`)
	case r.Method == http.MethodDelete && sub:
		p.deletes = append(p.deletes, id)
		if p.del != nil && p.del(w, id) {
			return
		}
		i := slices.Index(p.tokens, id)
		if i < 0 {
			reply(w, 500, `{"data":null}`)
			return
		}
		p.tokens = slices.Delete(p.tokens, i, i+1)
		reply(w, 200, `{"data":null}`)
	default:
		t.Errorf("unexpected %s %s", r.Method, r.URL)
		reply(w, 501, `{}`)
	}
}

func (p *fakePVE) serveLogin(w http.ResponseWriter, r *http.Request) {
	p.logins++
	form, err := url.ParseQuery(readAll(p.t, r))
	if err != nil || r.Header.Get("Content-Type") != formType {
		p.t.Errorf("login form %v %q", err, r.Header.Get("Content-Type"))
	}
	if form.Encode() != (url.Values{"username": {p.user}, "password": {p.password}}).Encode() {
		p.t.Errorf("login %q", form.Encode())
		reply(w, 401, `{"data":null}`)
		return
	}
	if p.login != nil && p.login(w) {
		return
	}
	reply(w, 200, fmt.Sprintf(`{"data":{"username":%q,"ticket":%q,"CSRFPreventionToken":%q,"cap":{"vms":{}}}}`,
		p.user, pveTicket, pveCSRF))
}

func (p *fakePVE) serveCreate(w http.ResponseWriter, r *http.Request, id string) {
	form, err := url.ParseQuery(readAll(p.t, r))
	if err != nil || r.Header.Get("Content-Type") != formType {
		p.t.Errorf("create form %v", err)
	}
	p.created = form
	if form.Get("privsep") != "0" || form.Get("comment") != "symbolon-broker" || len(form) != 3 {
		p.t.Errorf("create %q", form.Encode())
	}
	if exp, ok := parseNamed(id, proxmoxPrefix); !ok || form.Get("expire") != strconv.FormatInt(exp, 10) {
		p.t.Errorf("token id %q expire %q", id, form.Get("expire"))
	}
	if p.create != nil && p.create(w, id) {
		return
	}
	p.tokens = append(p.tokens, id)
	reply(w, 200, fmt.Sprintf(`{"data":{"full-tokenid":%q,"info":{"privsep":0,"expire":%s},"value":%q}}`,
		p.user+"!"+id, form.Get("expire"), pveSecret))
}

func proxmoxConfig(t *testing.T, p *fakePVE, useTLS bool) *Proxmox {
	u, c := server(t, useTLS, p.ServeHTTP)
	return &Proxmox{URL: u + "/pve", User: p.user, Password: p.password, Client: c}
}

func TestProxmoxIssue(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		p := newFakePVE(t)
		x := proxmoxConfig(t, p, useTLS)
		is, err := x.Issue(context.Background(), 10*time.Minute, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.tokens) != 1 || p.logins != 1 {
			t.Fatal(p.tokens, p.logins)
		}
		id := p.tokens[0]
		exp, ok := parseNamed(id, proxmoxPrefix)
		if !ok || exp != now.Add(10*time.Minute).Unix() || !is.Expires.Equal(time.Unix(exp, 0)) {
			t.Fatalf("%q %v", id, is.Expires)
		}
		if is.Ref != p.user+"!"+id || string(is.Value) != "PVEAPIToken="+p.user+"!"+id+"="+pveSecret {
			t.Fatalf("ref %q", is.Ref)
		}
		if strings.Contains(fmt.Sprint(is), pveSecret) {
			t.Fatal("value printed")
		}
	}
	// Two issuances get two ids; a clock between seconds rounds the end up.
	p := newFakePVE(t)
	x := proxmoxConfig(t, p, false)
	for range 2 {
		if _, err := x.Issue(context.Background(), time.Minute, now.Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	}
	if p.tokens[0] == p.tokens[1] || p.created.Get("expire") != strconv.FormatInt(now.Unix()+61, 10) {
		t.Fatal(p.tokens, p.created)
	}
}

func TestValidProxmoxUser(t *testing.T) {
	for _, u := range []string{"agent-bot@pve", "a@pa", "a.b_c~#$%@Realm.x-1_y", strings.Repeat("u", 61) + "@pv"} {
		if !ValidProxmoxUser(u) {
			t.Errorf("%q refused", u)
		}
	}
	for _, u := range []string{"", "agent-bot", "@pve", "agent-bot@", "agent-bot@p", "agent-bot@1pve", "agent-bot@-pve",
		"agent bot@pve", "agent:bot@pve", "agent/bot@pve", "agent!bot@pve", "agent=bot@pve", "agent-bot@pve@pam",
		"agent-bot@pv e", "agent-bot@pve!x", "agent\x7f@pve", "agenté@pve", strings.Repeat("u", 62) + "@pv"} {
		if ValidProxmoxUser(u) {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestProxmoxConfig(t *testing.T) {
	ok := func() *Proxmox {
		return &Proxmox{URL: "https://pve.example.internal:8006", User: "agent-bot@pve", Password: "p",
			Client: NewClient(nil)}
	}
	if err := ok().check(); err != nil {
		t.Fatal(err)
	}
	edge := ok()
	edge.Password = strings.Repeat("\x00", proxmoxMaxPassword)
	if err := edge.check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Proxmox){
		"url http":      func(p *Proxmox) { p.URL = "http://pve.example.internal:8006" },
		"url slash":     func(p *Proxmox) { p.URL = "https://pve.example.internal:8006/" },
		"user":          func(p *Proxmox) { p.User = "agent-bot" },
		"password":      func(p *Proxmox) { p.Password = "" },
		"password long": func(p *Proxmox) { p.Password = strings.Repeat("p", proxmoxMaxPassword+1) },
		"client":        func(p *Proxmox) { p.Client = nil },
	} {
		x := ok()
		mut(x)
		_, err := x.Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, ErrConfig) {
			t.Errorf("issue %s: %v", name, err)
		}
		if _, err := x.Reap(context.Background(), now); !errors.Is(err, ErrConfig) {
			t.Errorf("reap %s: %v", name, err)
		}
	}
	for _, ttl := range []time.Duration{0, -1} {
		_, err := ok().Issue(context.Background(), ttl, now)
		isErr(t, err, ErrConfig)
	}
	for _, at := range []time.Time{time.Unix(-3600, 0), time.Unix(-60, 0)} { // the end is 0 at the latest
		_, err := ok().Issue(context.Background(), time.Minute, at)
		isErr(t, err, ErrConfig)
	}
}

func TestProxmoxIssueRefusals(t *testing.T) {
	answer := func(status int, body string) func(w http.ResponseWriter) bool {
		return func(w http.ResponseWriter) bool { reply(w, status, body); return true }
	}
	created := func(id, full, value string) string {
		return fmt.Sprintf(`{"data":{"full-tokenid":%q,"value":%q}}`, full, value)
	}
	for name, tc := range map[string]struct {
		login  func(w http.ResponseWriter) bool
		create func(id string) string // body of a 200 answer
		status int
		want   error
	}{
		"login 401":        {login: answer(401, `{"data":null}`), want: ErrUpstream},
		"login redirect":   {login: answer(302, `{}`), want: ErrUpstream},
		"login tfa":        {login: answer(200, `{"data":{"ticket":"PVE:!tfa!x","CSRFPreventionToken":"c","NeedTFA":1}}`), want: ErrResponse},
		"login no data":    {login: answer(200, `{"ticket":"PVE:x","CSRFPreventionToken":"c"}`), want: ErrResponse},
		"login data null":  {login: answer(200, `{"data":null}`), want: ErrResponse},
		"login data array": {login: answer(200, `{"data":[]}`), want: ErrResponse},
		"login no ticket":  {login: answer(200, `{"data":{"CSRFPreventionToken":"c"}}`), want: ErrResponse},
		"ticket prefix":    {login: answer(200, `{"data":{"ticket":"PMG:x","CSRFPreventionToken":"c"}}`), want: ErrResponse},
		"ticket semicolon": {login: answer(200, `{"data":{"ticket":"PVE:x;y","CSRFPreventionToken":"c"}}`), want: ErrResponse},
		"ticket long": {login: answer(200, `{"data":{"ticket":"PVE:`+strings.Repeat("x", proxmoxMaxTicket-3)+
			`","CSRFPreventionToken":"c"}}`), want: ErrResponse},
		"no csrf":    {login: answer(200, `{"data":{"ticket":"PVE:x"}}`), want: ErrResponse},
		"csrf empty": {login: answer(200, `{"data":{"ticket":"PVE:x","CSRFPreventionToken":""}}`), want: ErrResponse},
		"csrf newline": {login: answer(200, `{"data":{"ticket":"PVE:x","CSRFPreventionToken":"a\nb"}}`),
			want: ErrResponse},
		"create 403":  {status: 403, want: ErrUpstream},
		"create 500":  {status: 500, want: ErrUpstream},
		"create 201":  {status: 201, want: ErrUpstream},
		"no data":     {create: func(string) string { return `{"value":"` + pveSecret + `"}` }, want: ErrResponse},
		"other id":    {create: func(id string) string { return created(id, "agent%bot@pve!other", pveSecret) }, want: ErrResponse},
		"other user":  {create: func(id string) string { return created(id, "root@pam!"+id, pveSecret) }, want: ErrResponse},
		"no full id":  {create: func(string) string { return `{"data":{"value":"` + pveSecret + `"}}` }, want: ErrResponse},
		"no value":    {create: func(id string) string { return `{"data":{"full-tokenid":"agent%bot@pve!` + id + `"}}` }, want: ErrResponse},
		"value short": {create: func(id string) string { return created(id, "agent%bot@pve!"+id, pveSecret[1:]) }, want: ErrResponse},
		"value dashes": {create: func(id string) string {
			return created(id, "agent%bot@pve!"+id, strings.ReplaceAll(pveSecret, "-", "0"))
		}, want: ErrResponse},
		"value non-hex": {create: func(id string) string { return created(id, "agent%bot@pve!"+id, "g"+pveSecret[1:]) }, want: ErrResponse},
		"value number":  {create: func(id string) string { return `{"data":{"full-tokenid":"agent%bot@pve!` + id + `","value":1}}` }, want: ErrResponse},
	} {
		p := newFakePVE(t)
		p.login = tc.login
		p.create = func(w http.ResponseWriter, id string) bool {
			if tc.status != 0 {
				reply(w, tc.status, `{"data":null,"message":"`+pveSecret+`"}`)
				return true
			}
			if tc.create != nil {
				reply(w, 200, tc.create(id))
				return true
			}
			return false
		}
		_, err := proxmoxConfig(t, p, false).Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if strings.Contains(fmt.Sprint(err), p.password) || strings.Contains(fmt.Sprint(err), pveSecret[9:]) ||
			strings.Contains(fmt.Sprint(err), "PVE:") {
			t.Errorf("%s: secret in error %v", name, err)
		}
	}
	// The edges that pass: an upper-case UUID, a ticket of exactly 4096 bytes and a CSRF token of 1024.
	if _, err := parseProxmoxTicket([]byte(`{"data":{"ticket":"PVE:` + strings.Repeat("x", proxmoxMaxTicket-4) +
		`","CSRFPreventionToken":"` + strings.Repeat("c", proxmoxMaxCSRF) + `"}}`)); err != nil {
		t.Fatal(err)
	}
	if v, err := parseProxmoxToken([]byte(created("", "u@pve!sb", strings.ToUpper(pveSecret))), "u@pve!sb"); err != nil ||
		v != strings.ToUpper(pveSecret) {
		t.Fatal(v, err)
	}
	for _, s := range []string{`{"data":{"ticket":"PVE:x","CSRFPreventionToken":"` + strings.Repeat("c", proxmoxMaxCSRF+1) + `"}}`,
		`{"data":{"ticket":"PVE:x,y","CSRFPreventionToken":"c"}}`, `{"data":{"ticket":"PVE:x\"y","CSRFPreventionToken":"c"}}`,
		`{"data":{"ticket":"PVE:x\\y","CSRFPreventionToken":"c"}}`, `{"data":{"ticket":"PVE:x y","CSRFPreventionToken":"c"}}`,
		`{"data":{"ticket":"","CSRFPreventionToken":"c"}}`, `[]`} {
		if _, err := parseProxmoxTicket([]byte(s)); !errors.Is(err, ErrResponse) {
			t.Errorf("%.60s: %v", s, err)
		}
	}
}

func TestUUID(t *testing.T) {
	if !uuid(pveSecret) || !uuid(strings.ToUpper(pveSecret)) {
		t.Fatal("valid")
	}
	for i := range len(pveSecret) {
		b := []byte(pveSecret)
		if b[i] == '-' {
			b[i] = '0'
		} else {
			b[i] = '-'
		}
		if uuid(string(b)) {
			t.Errorf("position %d", i)
		}
	}
	if uuid(pveSecret+"0") || uuid("") {
		t.Fatal("length")
	}
	if uuid(pveSecret[:8] + "," + pveSecret[9:]) {
		t.Fatal("a byte below '-'")
	}
}

func pveID(i int, sec int64) string { return proxmoxTokenID(fmt.Sprintf("%016x", i), sec) }

func TestProxmoxReap(t *testing.T) {
	p := newFakePVE(t)
	x := proxmoxConfig(t, p, true)
	n := now.Unix()
	expired, current, edge := pveID(1, n-1), pveID(2, n+60), pveID(3, n)
	foreign := []string{"ci", "sb-0123456789abcdef-01", "sb-0123456789ABCDEF-1", "symbolon-broker-0123456789abcdef-1",
		"sb-0123456789abcdef-1x", "Sb-0123456789abcdef-1"}
	p.tokens = append([]string{expired, current, edge}, foreign...)
	deleted, err := x.Reap(context.Background(), now)
	if err != nil || deleted != 1 {
		t.Fatal(deleted, err)
	}
	if p.has(expired) || !p.has(current) || !p.has(edge) || len(p.tokens) != 2+len(foreign) || p.logins != 1 {
		t.Fatal(p.tokens)
	}
	// Later every broker token has ended; the foreign ones stay.
	deleted, err = x.Reap(context.Background(), now.Add(time.Hour))
	if err != nil || deleted != 2 || !slices.Equal(p.tokens, foreign) {
		t.Fatal(deleted, err, p.tokens)
	}
	// Nothing to do: a login and a listing only.
	deleted, err = x.Reap(context.Background(), now.Add(time.Hour))
	if err != nil || deleted != 0 || len(p.deletes) != 3 {
		t.Fatal(deleted, err, p.deletes)
	}
}

func TestProxmoxReapRefusals(t *testing.T) {
	n := now.Unix()
	for name, tc := range map[string]struct {
		login   bool
		list    string // body of a 200 listing, "" = the fake's
		status  int    // status of the listing
		delFail int    // status of the second delete
		want    error
		deleted int
	}{
		"login":             {login: true, want: ErrUpstream},
		"list 500":          {status: 500, want: ErrUpstream},
		"list object":       {list: `{"data":{}}`, want: ErrResponse},
		"list null":         {list: `{"data":null}`, want: ErrResponse},
		"list no data":      {list: `[]`, want: ErrResponse},
		"list data missing": {list: `{"datum":[]}`, want: ErrResponse},
		"entry":             {list: `{"data":[1]}`, want: ErrResponse},
		"entry no id":       {list: `{"data":[{"comment":"x"}]}`, want: ErrResponse},
		"entry id type":     {list: `{"data":[{"tokenid":1}]}`, want: ErrResponse},
		"too many":          {list: `{"data":[` + strings.Repeat(`{"tokenid":"x"},`, proxmoxMaxTokens) + `{"tokenid":"x"}]}`, want: ErrResponse},
		"delete fails":      {delFail: 403, want: ErrUpstream, deleted: 1},
	} {
		p := newFakePVE(t)
		p.tokens = []string{pveID(1, n-2), pveID(2, n-1)}
		if tc.login {
			p.login = func(w http.ResponseWriter) bool { reply(w, 401, `{}`); return true }
		}
		p.list = func(w http.ResponseWriter) bool {
			if tc.status != 0 {
				reply(w, tc.status, `{}`)
				return true
			}
			if tc.list != "" {
				reply(w, 200, tc.list)
				return true
			}
			return false
		}
		p.del = func(w http.ResponseWriter, _ string) bool {
			if tc.delFail != 0 && len(p.deletes) == 2 {
				reply(w, tc.delFail, `{}`)
				return true
			}
			return false
		}
		deleted, err := proxmoxConfig(t, p, false).Reap(context.Background(), now)
		if !errors.Is(err, tc.want) || deleted != tc.deleted {
			t.Errorf("%s: %d %v, want %v", name, deleted, err, tc.want)
		}
	}
	// The most tokens one listing may hold.
	var entries []string
	for range proxmoxMaxTokens {
		entries = append(entries, `{"tokenid":"x"}`)
	}
	if ids, err := parseProxmoxList([]byte(`{"data":[` + strings.Join(entries, ",") + `]}`)); err != nil ||
		len(ids) != proxmoxMaxTokens {
		t.Fatal(len(ids), err)
	}
}
