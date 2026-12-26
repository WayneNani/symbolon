package tokens

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Ids of the Cloudflare tests (32 lowercase hex digits each).
var (
	cfAccount = strings.Repeat("a1", 16)
	cfZone    = strings.Repeat("b2", 16)
	cfGroup   = strings.Repeat("c3", 16)
	cfGroup2  = strings.Repeat("d4", 16)
	// cfParent and cfValue are a parent token and a minted token, built at run time.
	cfParent = strings.Repeat("Pa_", 13) + "x"
	cfValue  = strings.Repeat("Mi-", 13) + "y"
)

// cfPolicies are the policies of the tests: DNS edit on one zone, account read on one account.
func cfPolicies() []CloudflarePolicy {
	return []CloudflarePolicy{
		{Effect: "allow", PermissionGroups: []CloudflareGroup{{ID: cfGroup}},
			Resources: map[string]string{cloudflareZone + cfZone: "*"}},
		{Effect: "allow", PermissionGroups: []CloudflareGroup{{ID: cfGroup2}, {ID: cfGroup}},
			Resources: map[string]string{cloudflareAccount + cfAccount: "*"}},
	}
}

type cfTok struct {
	id   string
	name string
}

// fakeCloudflare is the token API of Cloudflare for a parent token: user tokens, or account tokens with account.
type fakeCloudflare struct {
	t       *testing.T
	account string // "" = user tokens

	mu      sync.Mutex
	tokens  []cfTok
	next    int
	bodies  []string // the bodies of the creations
	pages   []string // the queries of the listings
	deletes []string
	// Overrides.
	create func(w http.ResponseWriter, name, expires string) bool
	list   func(w http.ResponseWriter, page int) bool
	del    func(w http.ResponseWriter, id string) bool
}

func (f *fakeCloudflare) add(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	id := fmt.Sprintf("%032x", f.next)
	f.tokens = append(f.tokens, cfTok{id: id, name: name})
	return id
}

func (f *fakeCloudflare) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, tok := range f.tokens {
		out = append(out, tok.name)
	}
	return out
}

func (f *fakeCloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := f.t
	if r.Method != http.MethodPost {
		if r.Header.Get("Content-Type") != "" {
			t.Errorf("%s with content type %q", r.Method, r.Header.Get("Content-Type"))
		}
	}
	if r.Header.Get("Authorization") != "Bearer "+cfParent {
		t.Errorf("authorization %q", r.Header.Get("Authorization"))
		reply(w, 403, `{"success":false}`)
		return
	}
	base := "/client/v4/user/tokens"
	if f.account != "" {
		base = "/client/v4/accounts/" + f.account + "/tokens"
	}
	id, sub := strings.CutPrefix(r.URL.Path, base+"/")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == base:
		f.serveCreate(w, r)
	case r.Method == http.MethodGet && r.URL.Path == base:
		f.serveList(w, r)
	case r.Method == http.MethodDelete && sub:
		f.serveDelete(w, id)
	default:
		t.Errorf("unexpected %s %s", r.Method, r.URL)
		reply(w, 404, `{"success":false}`)
	}
}

func (f *fakeCloudflare) serveCreate(w http.ResponseWriter, r *http.Request) {
	t := f.t
	if r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("content type %q", r.Header.Get("Content-Type"))
	}
	body := readAll(t, r)
	var c struct {
		Name      string             `json:"name"`
		Policies  []CloudflarePolicy `json:"policies"`
		NotBefore string             `json:"not_before"`
		ExpiresOn string             `json:"expires_on"`
		Condition *struct {
			RequestIP struct {
				In []string `json:"in"`
			} `json:"request_ip"`
		} `json:"condition"`
	}
	d := json.NewDecoder(strings.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		t.Errorf("body %v", err)
	}
	exp, ok := parseNamed(c.Name, brokerPrefix)
	if !ok || c.ExpiresOn != time.Unix(exp, 0).UTC().Format(time.RFC3339) {
		t.Errorf("name %q expires_on %q", c.Name, c.ExpiresOn)
	}
	f.mu.Lock()
	f.bodies = append(f.bodies, body)
	f.mu.Unlock()
	if f.create != nil && f.create(w, c.Name, c.ExpiresOn) {
		return
	}
	id := f.add(c.Name)
	reply(w, 200, fmt.Sprintf(`{"success":true,"errors":[],"messages":[],"result":{"id":%q,"name":%q,`+
		`"status":"active","issued_on":"2026-12-12T10:00:00Z","not_before":%q,"expires_on":%q,"policies":[],"value":%q}}`,
		id, c.Name, c.NotBefore, c.ExpiresOn, cfValue))
}

func (f *fakeCloudflare) serveList(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pages = append(f.pages, r.URL.RawQuery)
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if r.URL.Query().Get("per_page") != "50" || page < 1 {
		f.t.Errorf("query %q", r.URL.RawQuery)
	}
	if f.list != nil && f.list(w, page) {
		return
	}
	var entries []string
	for i, tok := range f.tokens {
		if i/cloudflarePage == page-1 {
			entries = append(entries, fmt.Sprintf(`{"id":%q,"name":%q,"status":"expired"}`, tok.id, tok.name))
		}
	}
	reply(w, 200, `{"success":true,"errors":[],"result":[`+strings.Join(entries, ",")+`],"result_info":{"page":`+
		strconv.Itoa(page)+`}}`)
}

func (f *fakeCloudflare) serveDelete(w http.ResponseWriter, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, id)
	if f.del != nil && f.del(w, id) {
		return
	}
	i := slices.IndexFunc(f.tokens, func(t cfTok) bool { return t.id == id })
	if i < 0 {
		reply(w, 404, `{"success":false}`)
		return
	}
	f.tokens = slices.Delete(f.tokens, i, i+1)
	reply(w, 200, `{"success":true,"result":{"id":"`+id+`"}}`)
}

func cloudflareConfig(t *testing.T, f *fakeCloudflare, useTLS bool) *Cloudflare {
	u, c := server(t, useTLS, f.ServeHTTP)
	return &Cloudflare{API: u + "/client/v4", Token: cfParent, AccountID: f.account, Policies: cfPolicies(), Client: c}
}

func TestCloudflareIssue(t *testing.T) {
	for _, account := range []string{"", cfAccount} {
		f := &fakeCloudflare{t: t, account: account}
		c := cloudflareConfig(t, f, account == "")
		c.RequestIPs = []string{"192.0.2.0/24", "2001:db8::/32"}
		is, err := c.Issue(context.Background(), 10*time.Minute, now)
		if err != nil {
			t.Fatal(err)
		}
		if string(is.Value) != cfValue || !is.Expires.Equal(now.Add(10*time.Minute)) {
			t.Fatalf("%v", is.Expires)
		}
		name := f.names()[0]
		if is.Ref != name+"/"+fmt.Sprintf("%032x", 1) {
			t.Fatalf("ref %q", is.Ref)
		}
		want := `{"name":"` + name + `","policies":[{"effect":"allow","permission_groups":[{"id":"` + cfGroup +
			`"}],"resources":{"com.cloudflare.api.account.zone.` + cfZone + `":"*"}},{"effect":"allow",` +
			`"permission_groups":[{"id":"` + cfGroup2 + `"},{"id":"` + cfGroup + `"}],"resources":{` +
			`"com.cloudflare.api.account.` + cfAccount + `":"*"}}],"not_before":"2026-12-12T09:59:00Z",` +
			`"expires_on":"2026-12-12T10:10:00Z","condition":{"request_ip":{"in":["192.0.2.0/24","2001:db8::/32"]}}}`
		if f.bodies[0] != want {
			t.Fatalf("body\n%s\nwant\n%s", f.bodies[0], want)
		}
	}
	// Without request ips there is no condition; the end is rounded up to a second.
	f := &fakeCloudflare{t: t}
	if _, err := cloudflareConfig(t, f, false).Issue(context.Background(), time.Minute,
		now.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.bodies[0], "condition") || !strings.Contains(f.bodies[0], `"expires_on":"2026-12-12T10:01:01Z"`) {
		t.Fatal(f.bodies[0])
	}
}

func TestCheckCloudflarePolicies(t *testing.T) {
	if err := CheckCloudflarePolicies(cfPolicies()); err != nil {
		t.Fatal(err)
	}
	// The upper limits.
	var max []CloudflarePolicy
	for range cloudflareMaxPolicies {
		p := CloudflarePolicy{Effect: "allow", Resources: map[string]string{}}
		for i := range cloudflareMaxGroups {
			p.PermissionGroups = append(p.PermissionGroups, CloudflareGroup{ID: fmt.Sprintf("%032x", i)})
		}
		for i := range cloudflareMaxResources {
			p.Resources[fmt.Sprintf("%s%032x", cloudflareZone, i)] = "*"
		}
		max = append(max, p)
	}
	if err := CheckCloudflarePolicies(max); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		mod  func(ps []CloudflarePolicy) []CloudflarePolicy
		want string
	}{
		"none":     {func([]CloudflarePolicy) []CloudflarePolicy { return nil }, "no policies"},
		"too many": {func(ps []CloudflarePolicy) []CloudflarePolicy { return append(max, ps[0]) }, "more than 16 policies"},
		"deny": {func(ps []CloudflarePolicy) []CloudflarePolicy { ps[1].Effect = "deny"; return ps },
			`policy 1: effect "deny"`},
		"no effect": {func(ps []CloudflarePolicy) []CloudflarePolicy { ps[0].Effect = ""; return ps },
			`policy 0: effect ""`},
		"group long": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].PermissionGroups[0].ID = cfGroup + "c3"
			return ps
		}, `policy 0: permission group "` + cfGroup + `c3"`},
		"empty value": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[1].Resources[cloudflareAccount+cfAccount] = ""
			return ps
		}, `policy 1: resource ` + cloudflareAccount + cfAccount + `: value ""`},
		"no groups": {func(ps []CloudflarePolicy) []CloudflarePolicy { ps[0].PermissionGroups = nil; return ps },
			"policy 0: no permission groups"},
		"groups": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].PermissionGroups = append(max[0].PermissionGroups, CloudflareGroup{ID: cfGroup})
			return ps
		}, "policy 0: more than 64 permission groups"},
		"group upper": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].PermissionGroups[0].ID = strings.ToUpper(cfGroup)
			return ps
		}, `policy 0: permission group "` + strings.ToUpper(cfGroup) + `"`},
		"group short": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].PermissionGroups[0].ID = cfGroup[1:]
			return ps
		}, `policy 0: permission group "` + cfGroup[1:] + `"`},
		"no resources": {func(ps []CloudflarePolicy) []CloudflarePolicy { ps[0].Resources = nil; return ps },
			"policy 0: no resources"},
		"resources": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].Resources = max[0].Resources
			ps[0].Resources[cloudflareAccount+cfAccount] = "*"
			return ps
		}, "policy 0: more than 64 resources"},
		"all zones": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].Resources = map[string]string{"com.cloudflare.api.account.zone.*": "*"}
			return ps
		}, `policy 0: resource "com.cloudflare.api.account.zone.*"`},
		"all accounts": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].Resources = map[string]string{"com.cloudflare.api.account.*": "*"}
			return ps
		}, `policy 0: resource "com.cloudflare.api.account.*"`},
		"bare id": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].Resources = map[string]string{cfZone: "*"}
			return ps
		}, `policy 0: resource "` + cfZone + `"`},
		"user": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].Resources = map[string]string{"com.cloudflare.api.user." + cfZone: "*"}
			return ps
		}, `policy 0: resource "com.cloudflare.api.user.` + cfZone + `"`},
		"zone short": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[0].Resources = map[string]string{cloudflareZone + cfZone[1:]: "*"}
			return ps
		}, `policy 0: resource "` + cloudflareZone + cfZone[1:] + `"`},
		"value": {func(ps []CloudflarePolicy) []CloudflarePolicy {
			ps[1].Resources[cloudflareAccount+cfAccount] = "read"
			return ps
		}, `policy 1: resource ` + cloudflareAccount + cfAccount + `: value "read"`},
	} {
		err := CheckCloudflarePolicies(tc.mod(cfPolicies()))
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckRequestIPs(t *testing.T) {
	var max []string
	for i := range cloudflareMaxIPs {
		max = append(max, fmt.Sprintf("2001:db8:%x::/48", i+1))
	}
	for _, ips := range [][]string{nil, {"192.0.2.0/24", "192.0.2.1/32", "::/0"}, max} {
		if err := CheckRequestIPs(ips); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		ips  []string
		want string
	}{
		{append(max, "192.0.2.0/24"), "more than 32 request ips"},
		{[]string{"192.0.2.1"}, `request ip "192.0.2.1"`},
		{[]string{"x"}, `request ip "x"`},
		{[]string{" 192.0.2.0/24"}, `request ip " 192.0.2.0/24"`},
		{[]string{"192.0.2.1/24"}, `request ip "192.0.2.1/24" is not canonical`},
		{[]string{"2001:DB8::/32"}, `request ip "2001:DB8::/32" is not canonical`},
	} {
		if err := CheckRequestIPs(tc.ips); err == nil || err.Error() != tc.want {
			t.Errorf("%q: %v", tc.ips, err)
		}
	}
}

func TestCloudflareConfig(t *testing.T) {
	ok := func() *Cloudflare {
		return &Cloudflare{API: CloudflareAPI, Token: cfParent, Policies: cfPolicies(), Client: NewClient(nil)}
	}
	if err := ok().check(); err != nil {
		t.Fatal(err)
	}
	edge := ok()
	edge.Token, edge.AccountID = strings.Repeat("~", cloudflareMaxToken), cfAccount
	if err := edge.check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Cloudflare){
		"api http":     func(c *Cloudflare) { c.API = "http://api.cloudflare.com/client/v4" },
		"api slash":    func(c *Cloudflare) { c.API = CloudflareAPI + "/" },
		"token":        func(c *Cloudflare) { c.Token = "" },
		"token long":   func(c *Cloudflare) { c.Token = strings.Repeat("t", cloudflareMaxToken+1) },
		"token space":  func(c *Cloudflare) { c.Token = "a b" },
		"account":      func(c *Cloudflare) { c.AccountID = "acct" },
		"account path": func(c *Cloudflare) { c.AccountID = cfAccount[2:] + "/.." },
		"policies":     func(c *Cloudflare) { c.Policies = nil },
		"request ips":  func(c *Cloudflare) { c.RequestIPs = []string{"x"} },
		"client":       func(c *Cloudflare) { c.Client = nil },
	} {
		c := ok()
		mut(c)
		if _, err := c.Issue(context.Background(), time.Minute, now); !errors.Is(err, ErrConfig) {
			t.Errorf("issue %s: %v", name, err)
		}
		if _, err := c.Reap(context.Background(), now); !errors.Is(err, ErrConfig) {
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

func TestCloudflareIssueRefusals(t *testing.T) {
	result := func(members string) func(name, expires string) string {
		return func(name, expires string) string {
			return `{"success":true,"result":{` + fmt.Sprintf(members, name, expires) + `}}`
		}
	}
	id := `"id":"` + cfZone + `"`
	value := `"value":"` + cfValue + `"`
	for name, tc := range map[string]struct {
		status int
		body   func(name, expires string) string
		want   error
	}{
		"forbidden":     {status: 403, want: ErrUpstream},
		"created":       {status: 201, want: ErrUpstream},
		"redirect":      {status: 301, want: ErrUpstream},
		"not an object": {body: func(string, string) string { return `[]` }, want: ErrResponse},
		"no success": {body: func(name, expires string) string {
			return strings.Replace(result(id+`,"name":%q,"expires_on":%q,`+value)(name, expires), `"success":true,`, "", 1)
		}, want: ErrResponse},
		"success false":  {body: func(string, string) string { return `{"success":false,"result":{}}` }, want: ErrResponse},
		"success string": {body: func(string, string) string { return `{"success":"true","result":{}}` }, want: ErrResponse},
		"no result":      {body: func(string, string) string { return `{"success":true}` }, want: ErrResponse},
		"result null":    {body: func(string, string) string { return `{"success":true,"result":null}` }, want: ErrResponse},
		"no id":          {body: result(`"name":%q,"expires_on":%q,` + value), want: ErrResponse},
		"id short":       {body: result(`"id":"abc","name":%q,"expires_on":%q,` + value), want: ErrResponse},
		"other name":     {body: result(id + `,"name":"x%.0s","expires_on":%q,` + value), want: ErrResponse},
		"no name":        {body: result(id + `%.0s,"expires_on":%q,` + value), want: ErrResponse},
		"no expiry":      {body: result(id + `,"name":%q%.0s,` + value), want: ErrResponse},
		"expiry text":    {body: result(id + `,"name":%q,"expires_on":"soon%.0s",` + value), want: ErrResponse},
		"expiry later": {body: func(name, _ string) string {
			return result(id+`,"name":%q,"expires_on":%q,`+value)(name, "2026-12-12T11:00:00Z")
		}, want: ErrResponse},
		"no value":    {body: result(id + `,"name":%q,"expires_on":%q`), want: ErrResponse},
		"value short": {body: result(id + `,"name":%q,"expires_on":%q,"value":"` + cfValue[:15] + `"`), want: ErrResponse},
		"value long": {body: result(id + `,"name":%q,"expires_on":%q,"value":"` + strings.Repeat("v", cloudflareMaxToken+1) + `"`),
			want: ErrResponse},
		"value space": {body: result(id + `,"name":%q,"expires_on":%q,"value":"` + cfValue + ` x"`), want: ErrResponse},
		"value inner =": {body: result(id + `,"name":%q,"expires_on":%q,"value":"` + cfValue + `=x"`),
			want: ErrResponse},
	} {
		f := &fakeCloudflare{t: t}
		f.create = func(w http.ResponseWriter, name, expires string) bool {
			if tc.status != 0 {
				reply(w, tc.status, `{"success":false,"value":"`+cfValue+`"}`)
				return true
			}
			reply(w, 200, tc.body(name, expires))
			return true
		}
		_, err := cloudflareConfig(t, f, false).Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if strings.Contains(fmt.Sprint(err), cfValue) || strings.Contains(fmt.Sprint(err), cfParent) {
			t.Errorf("%s: secret in error", name)
		}
	}
	// The edges that pass: a padded token of the longest length, an expires_on with another zone.
	f := &fakeCloudflare{t: t}
	f.create = func(w http.ResponseWriter, name, _ string) bool {
		reply(w, 200, result(id+`,"name":%q,"expires_on":%q,"value":"`+strings.Repeat("A", cloudflareMaxToken-2)+`=="`)(
			name, "2026-12-12T11:01:00+01:00"))
		return true
	}
	if _, err := cloudflareConfig(t, f, false).Issue(context.Background(), time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if !b64token(strings.Repeat("a", cloudflareMinToken)) || b64token("=") {
		t.Fatal("b64token")
	}
}

func cfName(i int, sec int64) string { return brokerName(fmt.Sprintf("%016x", i), sec) }

func TestCloudflareReap(t *testing.T) {
	f := &fakeCloudflare{t: t, account: cfAccount}
	c := cloudflareConfig(t, f, true)
	n := now.Unix()
	f.add("parent")
	expired := f.add(cfName(1, n-1))
	f.add(cfName(2, n))
	f.add(cfName(3, n+60))
	f.add("symbolon-broker-0123456789abcdef-01")
	f.add("sb-0123456789abcdef-1")
	deleted, err := c.Reap(context.Background(), now)
	if err != nil || deleted != 1 || len(f.deletes) != 1 || f.deletes[0] != expired {
		t.Fatal(deleted, err, f.deletes)
	}
	if len(f.pages) != 1 || f.pages[0] != "page=1&per_page=50" {
		t.Fatal(f.pages)
	}
	deleted, err = c.Reap(context.Background(), now.Add(time.Hour))
	if err != nil || deleted != 2 {
		t.Fatal(deleted, err)
	}
	if names := f.names(); !slices.Equal(names, []string{"parent", "symbolon-broker-0123456789abcdef-01",
		"sb-0123456789abcdef-1"}) {
		t.Fatal(names)
	}
}

func TestCloudflareReapPages(t *testing.T) {
	f := &fakeCloudflare{t: t}
	c := cloudflareConfig(t, f, false)
	n := now.Unix()
	// 50 foreign tokens fill page 1, page 2 holds the expired ones.
	for i := range cloudflarePage {
		f.add(fmt.Sprintf("laptop-%d", i))
	}
	for i := range 3 {
		f.add(cfName(i, n-10))
	}
	deleted, err := c.Reap(context.Background(), now)
	if err != nil || deleted != 3 || len(f.pages) != 2 || f.pages[1] != "page=2&per_page=50" {
		t.Fatal(deleted, err, f.pages)
	}
	// A full last page ends at cloudflareMaxPages.
	f.pages = nil
	f.list = func(w http.ResponseWriter, _ int) bool {
		var b bytes.Buffer
		b.WriteString(`{"success":true,"result":[`)
		for i := range cloudflarePage {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"id":"%032x","name":"x"}`, i)
		}
		b.WriteString(`]}`)
		reply(w, 200, b.String())
		return true
	}
	if _, err := c.Reap(context.Background(), now); err != nil || len(f.pages) != cloudflareMaxPages {
		t.Fatal(err, len(f.pages))
	}
}

func TestCloudflareReapRefusals(t *testing.T) {
	n := now.Unix()
	for name, tc := range map[string]struct {
		list    string // body of a 200 listing
		status  int    // status of the listing
		delete  int    // status of the second delete
		want    error
		deleted int
	}{
		"list 403":      {status: 403, want: ErrUpstream},
		"list success":  {list: `{"success":false,"result":[]}`, want: ErrResponse},
		"list object":   {list: `{"success":true,"result":{}}`, want: ErrResponse},
		"list null":     {list: `{"success":true,"result":null}`, want: ErrResponse},
		"too many":      {list: `{"success":true,"result":[` + strings.Repeat(`{},`, cloudflarePage) + `{}]}`, want: ErrResponse},
		"entry":         {list: `{"success":true,"result":[1]}`, want: ErrResponse},
		"entry no id":   {list: `{"success":true,"result":[{"name":"x"}]}`, want: ErrResponse},
		"entry bad id":  {list: `{"success":true,"result":[{"id":"x","name":"x"}]}`, want: ErrResponse},
		"entry no name": {list: `{"success":true,"result":[{"id":"` + cfZone + `"}]}`, want: ErrResponse},
		"delete 403":    {delete: 403, want: ErrUpstream, deleted: 1},
		"delete gone":   {delete: 404, deleted: 1},
	} {
		f := &fakeCloudflare{t: t}
		f.add(cfName(1, n-2))
		f.add(cfName(2, n-1))
		f.list = func(w http.ResponseWriter, _ int) bool {
			if tc.status != 0 {
				reply(w, tc.status, `{"success":false}`)
				return true
			}
			if tc.list != "" {
				reply(w, 200, tc.list)
				return true
			}
			return false
		}
		f.del = func(w http.ResponseWriter, _ string) bool {
			if tc.delete != 0 && len(f.deletes) == 2 {
				reply(w, tc.delete, `{"success":false}`)
				return true
			}
			return false
		}
		deleted, err := cloudflareConfig(t, f, false).Reap(context.Background(), now)
		if !errors.Is(err, tc.want) || deleted != tc.deleted {
			t.Errorf("%s: %d %v, want %v", name, deleted, err, tc.want)
		}
	}
	// Unreachable.
	c := &Cloudflare{API: "http://127.0.0.1:1", Token: cfParent, Policies: cfPolicies(), Client: NewClient(nil)}
	if _, err := c.Reap(context.Background(), now); !errors.Is(err, ErrUpstream) {
		t.Fatal(err)
	}
	f := &fakeCloudflare{t: t}
	f.add(cfName(1, n-2))
	cc := cloudflareConfig(t, f, false)
	cc.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodDelete {
			return nil, errors.New("down")
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	if _, err := cc.Reap(context.Background(), now); !errors.Is(err, ErrUpstream) {
		t.Fatal(err)
	}
}
