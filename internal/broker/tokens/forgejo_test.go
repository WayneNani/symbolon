package tokens

import (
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

// fakeForgejo is a Forgejo token API of one user with request checks.
type fakeForgejo struct {
	t        *testing.T
	user     string // as escaped in the path
	login    string // the basic-auth user
	password string

	mu      sync.Mutex
	tokens  []forgejoTok
	nextID  int64
	pages   []int
	deletes []int64
	// Overrides of single answers.
	create   func(w http.ResponseWriter) bool
	list     func(w http.ResponseWriter, page int) bool
	del      func(w http.ResponseWriter, id int64) bool
	lastBody string
}

type forgejoTok struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func newFakeForgejo(t *testing.T) *fakeForgejo {
	return &fakeForgejo{t: t, user: "agent%2Fbot%20one", login: "agent/bot one", password: "pw:with colon", nextID: 1}
}

func (f *fakeForgejo) add(name string) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.nextID
	f.nextID++
	f.tokens = append(f.tokens, forgejoTok{ID: id, Name: name})
	return id
}

func (f *fakeForgejo) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, tok := range f.tokens {
		out = append(out, tok.Name)
	}
	return out
}

func (f *fakeForgejo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.t
	user, pw, ok := r.BasicAuth()
	if !ok || user != f.login || pw != f.password {
		t.Errorf("basic auth %q %q %v", user, pw, ok)
		reply(w, 401, `{}`)
		return
	}
	if r.Header.Get("User-Agent") != "symbolon-broker" {
		t.Errorf("user agent %q", r.Header.Get("User-Agent"))
	}
	base := "/forgejo/api/v1/users/" + f.user + "/tokens"
	switch {
	case r.Method == http.MethodPost && r.URL.EscapedPath() == base:
		f.serveCreate(w, r)
	case r.Method == http.MethodGet && r.URL.EscapedPath() == base:
		f.serveList(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.EscapedPath(), base+"/"):
		id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.EscapedPath(), base+"/"), 10, 64)
		if err != nil {
			t.Errorf("delete path %q", r.URL.EscapedPath())
		}
		f.serveDelete(w, id)
	default:
		t.Errorf("unexpected %s %s", r.Method, r.URL.EscapedPath())
		w.WriteHeader(404)
	}
}

func (f *fakeForgejo) serveCreate(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Content-Type") != "application/json" {
		f.t.Errorf("content type %q", r.Header.Get("Content-Type"))
	}
	f.lastBody = readAll(f.t, r)
	if f.create != nil && f.create(w) {
		return
	}
	var req struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(f.lastBody), &req); err != nil {
		f.t.Errorf("body %v", err)
	}
	id := f.nextID
	f.nextID++
	f.tokens = append(f.tokens, forgejoTok{ID: id, Name: req.Name})
	reply(w, 201, fmt.Sprintf(`{"id":%d,"name":%q,"sha1":"0123456789abcdef0123456789abcdef01234567","token_last_eight":"01234567","scopes":["read:repository"]}`, id, req.Name))
}

func (f *fakeForgejo) serveList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("limit") != "50" {
		f.t.Errorf("limit %q", q.Get("limit"))
	}
	page, err := strconv.Atoi(q.Get("page"))
	if err != nil {
		f.t.Errorf("page %q", q.Get("page"))
	}
	f.pages = append(f.pages, page)
	if f.list != nil && f.list(w, page) {
		return
	}
	lo := min((page-1)*50, len(f.tokens))
	hi := min(lo+50, len(f.tokens))
	type entry struct {
		ID         int64    `json:"id"`
		Name       string   `json:"name"`
		Sha1       string   `json:"sha1"`
		LastEight  string   `json:"token_last_eight"`
		Scopes     []string `json:"scopes"`
		Unexpected any      `json:"x-extra"`
	}
	out := []entry{}
	for _, tok := range f.tokens[lo:hi] {
		out = append(out, entry{ID: tok.ID, Name: tok.Name, LastEight: "abcdefgh", Scopes: []string{"all"},
			Unexpected: map[string]any{"a": []int{1}}})
	}
	b, _ := json.Marshal(out)
	reply(w, 200, string(b))
}

func (f *fakeForgejo) serveDelete(w http.ResponseWriter, id int64) {
	f.deletes = append(f.deletes, id)
	if f.del != nil && f.del(w, id) {
		return
	}
	i := slices.IndexFunc(f.tokens, func(tok forgejoTok) bool { return tok.ID == id })
	if i < 0 {
		reply(w, 404, `{"message":"not found"}`)
		return
	}
	f.tokens = slices.Delete(f.tokens, i, i+1)
	w.WriteHeader(http.StatusNoContent)
}

// forgejoConfig returns an adapter for fake f.
func forgejoConfig(t *testing.T, f *fakeForgejo, useTLS bool) *Forgejo {
	u, c := server(t, useTLS, f.ServeHTTP)
	return &Forgejo{URL: u + "/forgejo", User: f.login, Password: f.password,
		Scopes: []string{"read:repository", "write:issue"}, Client: c}
}

func TestForgejoIssue(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		f := newFakeForgejo(t)
		fj := forgejoConfig(t, f, useTLS)
		at := now.Add(250 * time.Millisecond)
		is, err := fj.Issue(context.Background(), 10*time.Minute, at)
		if err != nil {
			t.Fatal(err)
		}
		if string(is.Value) != "0123456789abcdef0123456789abcdef01234567" {
			t.Fatal("value")
		}
		// Rounded up to whole seconds.
		want := now.Add(10*time.Minute + time.Second)
		if !is.Expires.Equal(want) {
			t.Fatalf("expires %v, want %v", is.Expires, want)
		}
		exp, ok := parseNamed(is.Ref, brokerPrefix)
		if !ok {
			t.Fatalf("ref %q outside the grammar", is.Ref)
		}
		if exp != want.Unix() {
			t.Fatalf("name expiry %d", exp)
		}
		if f.names()[0] != is.Ref {
			t.Fatal("name at the service differs")
		}
		wantBody := `{"name":"` + is.Ref + `","scopes":["read:repository","write:issue"]}`
		if f.lastBody != wantBody {
			t.Fatalf("body %s", f.lastBody)
		}
	}
}

func TestForgejoIssueNames(t *testing.T) {
	f := newFakeForgejo(t)
	fj := forgejoConfig(t, f, false)
	a, err := fj.Issue(context.Background(), time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := fj.Issue(context.Background(), time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if a.Ref == b.Ref {
		t.Fatal("names repeat")
	}
	// A whole-second end is not rounded.
	if !a.Expires.Equal(now.Add(time.Minute)) {
		t.Fatalf("expires %v", a.Expires)
	}
	if !strings.HasPrefix(a.Ref, "symbolon-broker-") {
		t.Fatal("prefix")
	}
	if len(a.Ref) != len("symbolon-broker-")+16+1+len(strconv.FormatInt(now.Unix(), 10)) {
		t.Fatalf("name %q", a.Ref)
	}
}

func TestForgejoExpiry(t *testing.T) {
	for _, tc := range []struct {
		at   time.Time
		ttl  time.Duration
		want int64
	}{
		{time.Unix(100, 0), time.Second, 101},
		{time.Unix(100, 1), time.Second, 102},
		{time.Unix(100, 0), time.Nanosecond, 101},
		{time.Unix(100, 999999999), time.Nanosecond, 101},
		{time.Unix(-2, 0), time.Second, -1},
		{time.Unix(-2, 500), time.Second, 0},
	} {
		if got := expiryAfter(tc.at, tc.ttl); got != tc.want {
			t.Errorf("%v+%v: %d, want %d", tc.at, tc.ttl, got, tc.want)
		}
	}
}

// TestForgejoIssueBefore1970: an end before 1970 cannot be written in the name's grammar.
func TestForgejoIssueBefore1970(t *testing.T) {
	f := newFakeForgejo(t)
	fj := forgejoConfig(t, f, false)
	_, err := fj.Issue(context.Background(), time.Second, time.Unix(-1, 0))
	isErr(t, err, ErrConfig)
	_, err = fj.Issue(context.Background(), time.Second, time.Unix(-2, 0))
	isErr(t, err, ErrConfig)
	is, err := fj.Issue(context.Background(), time.Second, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(is.Ref, "-1") {
		t.Fatalf("ref %q", is.Ref)
	}
	if len(f.names()) != 1 {
		t.Fatal("request sent for a refused end")
	}
}

func TestForgejoConfig(t *testing.T) {
	ok := func() *Forgejo {
		return &Forgejo{URL: "https://example.org", User: "bot", Password: "pw", Scopes: []string{"read:repository"},
			Client: NewClient(nil)}
	}
	if err := ok().check(); err != nil {
		t.Fatal(err)
	}
	edge := ok()
	edge.User = strings.Repeat("u", 255)
	edge.Password = strings.Repeat("p", 1024)
	edge.Scopes = slices.Repeat([]string{strings.Repeat("a", 64)}, 16)
	if err := edge.check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Forgejo){
		"url http":         func(f *Forgejo) { f.URL = "http://example.org" },
		"url slash":        func(f *Forgejo) { f.URL = "https://example.org/" },
		"url query":        func(f *Forgejo) { f.URL = "https://example.org?x" },
		"user empty":       func(f *Forgejo) { f.User = "" },
		"user long":        func(f *Forgejo) { f.User = strings.Repeat("u", 256) },
		"user colon":       func(f *Forgejo) { f.User = "a:b" },
		"user control":     func(f *Forgejo) { f.User = "a\nb" },
		"password empty":   func(f *Forgejo) { f.Password = "" },
		"password long":    func(f *Forgejo) { f.Password = strings.Repeat("p", 1025) },
		"scopes none":      func(f *Forgejo) { f.Scopes = nil },
		"scopes many":      func(f *Forgejo) { f.Scopes = slices.Repeat([]string{"read:user"}, 17) },
		"scope empty":      func(f *Forgejo) { f.Scopes = []string{"read:user", ""} },
		"scope long":       func(f *Forgejo) { f.Scopes = []string{strings.Repeat("a", 65)} },
		"scope upper":      func(f *Forgejo) { f.Scopes = []string{"Read:user"} },
		"scope underscore": func(f *Forgejo) { f.Scopes = []string{"read_user"} },
		"client nil":       func(f *Forgejo) { f.Client = nil },
	} {
		f := ok()
		mut(f)
		_, err := f.Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%s: Issue %v", name, err)
		}
		_, err = f.Reap(context.Background(), now)
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%s: Reap %v", name, err)
		}
	}
	for _, ttl := range []time.Duration{0, -time.Second} {
		_, err := ok().Issue(context.Background(), ttl, now)
		isErr(t, err, ErrConfig)
	}
}

func TestForgejoIssueRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		ctype  string
		body   string
		want   error
	}{
		"unauthorized":   {401, "application/json", `{"message":"x"}`, ErrUpstream},
		"ok not created": {200, "application/json", `{"id":1,"sha1":"0123456789abcdef0123456789abcdef01234567"}`, ErrUpstream},
		"redirect":       {302, "application/json", `{}`, ErrUpstream},
		"content type":   {201, "text/html", `{"id":1,"sha1":"0123456789abcdef0123456789abcdef01234567"}`, ErrResponse},
		"malformed":      {201, "application/json", `{"id":1,`, ErrResponse},
		"array":          {201, "application/json", `[]`, ErrResponse},
		"id missing":     {201, "application/json", `{"sha1":"0123456789abcdef0123456789abcdef01234567"}`, ErrResponse},
		"id zero":        {201, "application/json", `{"id":0,"sha1":"0123456789abcdef0123456789abcdef01234567"}`, ErrResponse},
		"id string":      {201, "application/json", `{"id":"1","sha1":"0123456789abcdef0123456789abcdef01234567"}`, ErrResponse},
		"sha1 missing":   {201, "application/json", `{"id":1}`, ErrResponse},
		"sha1 null":      {201, "application/json", `{"id":1,"sha1":null}`, ErrResponse},
		"sha1 number":    {201, "application/json", `{"id":1,"sha1":1}`, ErrResponse},
		"sha1 empty":     {201, "application/json", `{"id":1,"sha1":""}`, ErrResponse},
		"sha1 39":        {201, "application/json", `{"id":1,"sha1":"0123456789abcdef0123456789abcdef0123456"}`, ErrResponse},
		"sha1 41":        {201, "application/json", `{"id":1,"sha1":"0123456789abcdef0123456789abcdef012345678"}`, ErrResponse},
		"sha1 upper":     {201, "application/json", `{"id":1,"sha1":"0123456789ABCDEF0123456789abcdef01234567"}`, ErrResponse},
		"sha1 nonhex":    {201, "application/json", `{"id":1,"sha1":"0123456789abcdefg123456789abcdef01234567"}`, ErrResponse},
		"oversized":      {201, "application/json", `{"id":1,"sha1":"0123456789abcdef0123456789abcdef01234567","x":"` + strings.Repeat("a", MaxBody) + `"}`, ErrResponse},
	} {
		f := newFakeForgejo(t)
		f.create = func(w http.ResponseWriter) bool {
			w.Header().Set("Content-Type", tc.ctype)
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
			return true
		}
		_, err := forgejoConfig(t, f, false).Issue(context.Background(), time.Minute, now)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if strings.Contains(fmt.Sprint(err), "0123456789abcdef") {
			t.Errorf("%s: token in error", name)
		}
	}
}

// expiredName is a broker token name that ended at sec.
func expiredName(i int, sec int64) string {
	return brokerName(fmt.Sprintf("%016x", i), sec)
}

func TestForgejoReap(t *testing.T) {
	f := newFakeForgejo(t)
	past, future := now.Add(-time.Second).Unix(), now.Add(time.Hour).Unix()
	var keep []string
	keepName := func(n string) {
		f.add(n)
		keep = append(keep, n)
	}
	var expired int
	for i := range 120 {
		switch i % 4 {
		case 0:
			f.add(expiredName(i, past))
			expired++
		case 1:
			keepName(expiredName(i, future))
		case 2:
			keepName(expiredName(i, now.Unix())) // ends exactly now: not before now
		default:
			keepName(fmt.Sprintf("personal-%d", i))
		}
	}
	for _, n := range []string{
		"symbolon-broker-",
		"symbolon-broker-0123456789abcdef",
		"symbolon-broker-0123456789abcdef-",
		"symbolon-broker-0123456789abcdef-01",
		"symbolon-broker-0123456789abcdef-+1",
		"symbolon-broker-0123456789abcdef--1",
		"symbolon-broker-0123456789abcdef-1 ",
		"symbolon-broker-0123456789abcdef-1x",
		"symbolon-broker-0123456789abcdef-9223372036854775808",
		"symbolon-broker-0123456789ABCDEF-1",
		"symbolon-broker-0123456789abcde-1",
		"symbolon-broker-0123456789abcdef0-1",
		"symbolon-broker-0123456789abcdef_1",
		"Symbolon-broker-0123456789abcdef-1",
		"xsymbolon-broker-0123456789abcdef-1",
		"symbolon-brokers-0123456789abcdef-1",
	} {
		keepName(n)
	}
	fj := forgejoConfig(t, f, true)
	n, err := fj.Reap(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if n != expired {
		t.Fatalf("deleted %d, want %d", n, expired)
	}
	if !slices.Equal(f.names(), keep) {
		t.Fatalf("left %v", f.names())
	}
	if !slices.Equal(f.pages, []int{1, 2, 3}) {
		t.Fatalf("pages %v", f.pages)
	}
	// A second run finds nothing.
	f.pages = nil
	n, err = fj.Reap(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("deleted %d", n)
	}
}

func TestParseForgejoName(t *testing.T) {
	for name, want := range map[string]int64{
		"symbolon-broker-0123456789abcdef-0":                   0,
		"symbolon-broker-0123456789abcdef-1":                   1,
		"symbolon-broker-ffffffffffffffff-1765533600":          1765533600,
		"symbolon-broker-0123456789abcdef-9223372036854775807": 1<<63 - 1,
	} {
		got, ok := parseNamed(name, brokerPrefix)
		if !ok || got != want {
			t.Errorf("%q: %d %v", name, got, ok)
		}
	}
	for _, name := range []string{"", "symbolon-broker-0123456789abcdef", "symbolon-broker-0123456789abcdef-",
		"symbolon-broker-0123456789abcdef-00", "symbolon-broker-0123456789abcdef--0", "symbolon-broker-0123456789abcdef-a",
		"symbolon-broker-0123456789abcdeg-1", "symbolon-broker-0123456789abcdef+1"} {
		if _, ok := parseNamed(name, brokerPrefix); ok {
			t.Errorf("%q accepted", name)
		}
	}
}

// TestForgejoReapPages: a full page is followed by the next one, a short one ends the listing, and at most 20
// pages are listed.
func TestForgejoReapPages(t *testing.T) {
	full := func(page int) string {
		var e []string
		for i := range 50 {
			e = append(e, fmt.Sprintf(`{"id":%d,"name":"t%d"}`, page*100+i, i))
		}
		return "[" + strings.Join(e, ",") + "]"
	}
	for _, tc := range []struct {
		last  int // the first page with fewer than 50 entries (0: none)
		pages int
	}{{1, 1}, {2, 2}, {0, 20}} {
		f := newFakeForgejo(t)
		f.list = func(w http.ResponseWriter, page int) bool {
			if page == tc.last {
				reply(w, 200, `[]`)
				return true
			}
			reply(w, 200, full(page))
			return true
		}
		n, err := forgejoConfig(t, f, false).Reap(context.Background(), now)
		if err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("deleted %d", n)
		}
		if len(f.pages) != tc.pages {
			t.Fatalf("last %d: pages %v", tc.last, f.pages)
		}
	}
	// 49 entries end the listing as well.
	f := newFakeForgejo(t)
	f.list = func(w http.ResponseWriter, page int) bool {
		reply(w, 200, strings.Replace(full(page), `{"id":`+strconv.Itoa(page*100)+`,"name":"t0"},`, "", 1))
		return true
	}
	if _, err := forgejoConfig(t, f, false).Reap(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if len(f.pages) != 1 {
		t.Fatalf("pages %v", f.pages)
	}
}

// TestForgejoReapListFirst: the expired tokens of every page are collected before the first delete, so deleting
// does not shift entries past the pagination.
func TestForgejoReapListFirst(t *testing.T) {
	f := newFakeForgejo(t)
	for i := range 60 {
		f.add(expiredName(i, 1))
	}
	n, err := forgejoConfig(t, f, false).Reap(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 60 {
		t.Fatalf("deleted %d", n)
	}
	if len(f.names()) != 0 {
		t.Fatal("tokens left")
	}
}

func TestForgejoReapGone(t *testing.T) {
	f := newFakeForgejo(t)
	f.add(expiredName(1, 1))
	f.add(expiredName(2, 1))
	f.del = func(w http.ResponseWriter, id int64) bool {
		if id == 1 {
			reply(w, 404, `{}`)
			return true
		}
		return false
	}
	n, err := forgejoConfig(t, f, false).Reap(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("deleted %d", n)
	}
}

func TestForgejoReapRefusals(t *testing.T) {
	entry := `{"id":1,"name":"symbolon-broker-0123456789abcdef-1"}`
	for name, tc := range map[string]struct {
		list string
		want error
	}{
		"object":       {`{}`, ErrResponse},
		"malformed":    {`[`, ErrResponse},
		"entry array":  {`[[]]`, ErrResponse},
		"entry null":   {`[null]`, ErrResponse},
		"id missing":   {`[{"name":"x"}]`, ErrResponse},
		"id negative":  {`[{"id":-1,"name":"x"}]`, ErrResponse},
		"name missing": {`[{"id":1}]`, ErrResponse},
		"name number":  {`[{"id":1,"name":1}]`, ErrResponse},
		"51 entries":   {"[" + strings.Repeat(entry+",", 50) + entry + "]", ErrResponse},
	} {
		f := newFakeForgejo(t)
		f.list = func(w http.ResponseWriter, _ int) bool {
			reply(w, 200, tc.list)
			return true
		}
		n, err := forgejoConfig(t, f, false).Reap(context.Background(), now)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if n != 0 {
			t.Errorf("%s: deleted %d", name, n)
		}
		if len(f.deletes) != 0 {
			t.Errorf("%s: deleted after a malformed listing", name)
		}
	}
	// 50 entries are a full page.
	f := newFakeForgejo(t)
	f.list = func(w http.ResponseWriter, page int) bool {
		if page == 1 {
			reply(w, 200, "["+strings.Repeat(entry+",", 49)+entry+"]")
			return true
		}
		reply(w, 200, "[]")
		return true
	}
	f.del = func(w http.ResponseWriter, _ int64) bool {
		w.WriteHeader(204)
		return true
	}
	n, err := forgejoConfig(t, f, false).Reap(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 50 {
		t.Fatalf("deleted %d", n)
	}
}

func TestForgejoReapUpstream(t *testing.T) {
	// Listing fails.
	f := newFakeForgejo(t)
	f.list = func(w http.ResponseWriter, _ int) bool {
		reply(w, 500, `{}`)
		return true
	}
	_, err := forgejoConfig(t, f, false).Reap(context.Background(), now)
	isErr(t, err, ErrUpstream)

	// The second delete fails: the first counts, the third is not tried.
	for _, fail := range []func(t *testing.T, w http.ResponseWriter){
		func(_ *testing.T, w http.ResponseWriter) { reply(w, 500, `{}`) },
		func(_ *testing.T, w http.ResponseWriter) { w.WriteHeader(http.StatusOK) },
		func(t *testing.T, w http.ResponseWriter) { hijack(t, w, "") },
	} {
		f := newFakeForgejo(t)
		for i := range 3 {
			f.add(expiredName(i, 1))
		}
		f.del = func(w http.ResponseWriter, id int64) bool {
			if id == 2 {
				fail(t, w)
				return true
			}
			return false
		}
		n, err := forgejoConfig(t, f, false).Reap(context.Background(), now)
		isErr(t, err, ErrUpstream)
		if n != 1 {
			t.Fatalf("deleted %d", n)
		}
		if !slices.Equal(f.deletes, []int64{1, 2}) {
			t.Fatalf("deletes %v", f.deletes)
		}
	}
}

func TestEndedBefore(t *testing.T) {
	if endedBefore("x", now) {
		t.Fatal("foreign name")
	}
	n := now.Unix()
	if !endedBefore(brokerName("0123456789abcdef", n-1), now) {
		t.Fatal("past")
	}
	if endedBefore(brokerName("0123456789abcdef", n), now) {
		t.Fatal("now")
	}
	if !endedBefore(brokerName("0123456789abcdef", n), now.Add(time.Nanosecond)) {
		t.Fatal("just past")
	}
}
