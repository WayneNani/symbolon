package health

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

const now = 1_800_000_000

// fakeRange is a range service: per password a count, everything else padding. It records the prefixes asked for
// and fails a prefix in fail.
type fakeRange struct {
	counts map[string]uint64 // password → count
	fail   map[string]error  // prefix → error
	bodies map[string]string // prefix → body instead of the generated one
	asked  []string
}

func (f *fakeRange) Range(_ context.Context, prefix string) ([]byte, error) {
	f.asked = append(f.asked, prefix)
	if err := f.fail[prefix]; err != nil {
		return nil, err
	}
	if b, ok := f.bodies[prefix]; ok {
		return []byte(b), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s:0\r\n", strings.Repeat("F", 35)) // padding
	for pw, c := range f.counts {
		d := crypto.PwnedDigest([]byte(pw))
		if d[:PrefixSize] == prefix {
			fmt.Fprintf(&b, "%s:%d\r\n", d[PrefixSize:], c)
		}
	}
	return []byte(b.String()), nil
}

func prefixOf(pw string) string { return crypto.PwnedDigest([]byte(pw))[:PrefixSize] }

var (
	vaultA = items.ID{0xa}
	vaultB = items.ID{0xb}
)

func login(id byte, title string, pws ...string) Input {
	p := &items.Plain{Type: items.TypeLogin, Title: title}
	for _, pw := range pws {
		p.Fields = append(p.Fields, items.Field{Kind: items.KindPassword, Value: pw})
	}
	return Input{Vault: vaultA, Item: items.ID{id}, Plain: p}
}

func findings(r *Report) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range r.Findings {
		m[f.Title] = f
	}
	return m
}

const strong = "kG8!vR2@pQ-7zT"

// TestCheckSelection: trash, tombstones, unsupported and absent plaintexts are skipped; only password fields count,
// empty ones not (HE-4, HE-5).
func TestCheckSelection(t *testing.T) {
	trashed := login(1, "trashed", "password")
	trashed.Plain.Trashed = now
	other := login(5, "fields", "")
	other.Plain.Fields = append(other.Plain.Fields, items.Field{Kind: items.KindPIN, Value: "1234"},
		items.Field{Kind: items.KindHidden, Value: "secret"}, items.Field{Kind: items.KindUsername, Value: "password"})
	in := []Input{
		trashed,
		{Item: items.ID{2}, Plain: &items.Plain{Type: items.TypeTombstone, Fields: []items.Field{{Kind: items.KindPassword, Value: "password"}}}},
		{Item: items.ID{3}, Plain: &items.Plain{Type: "future-type", Fields: []items.Field{{Kind: items.KindPassword, Value: "password"}}}},
		{Item: items.ID{4}},
		other,
		login(6, "weak", "password"),
	}
	r := Check(context.Background(), in, Options{Now: now})
	if r.Items != 1 || r.Passwords != 1 || len(r.Findings) != 1 || r.Findings[0].Title != "weak" {
		t.Fatalf("report: %+v", r)
	}
	if r.Leak != LeakSkipped || r.Checked != 0 || r.LeakErr != nil || !r.Problems() {
		t.Fatalf("leak: %+v", r)
	}
}

func TestCheckWeakAndReuse(t *testing.T) { // HE-11, HE-13, HE-14, HE-6
	shared := login(3, "family router", "same-"+strong)
	shared.Vault = vaultB
	in := []Input{
		login(1, "weak", "password", strong),
		login(2, "own router", "same-"+strong),
		shared,
		login(4, "twice in one item", strong+"x", strong+"x"),
		login(5, "strong", strong+"y"),
		login(6, "two groups", "same-"+strong, "other-"+strong),
		login(7, "partner", "other-"+strong),
	}
	r := Check(context.Background(), in, Options{Now: now})
	f := findings(r)
	if !f["weak"].Weak || f["weak"].Bits != 0 || f["weak"].Reused != 0 {
		t.Errorf("weak: %+v", f["weak"])
	}
	if _, ok := f["strong"]; ok {
		t.Error("strong item reported")
	}
	if _, ok := f["twice in one item"]; ok {
		t.Error("two equal fields of one item reported as reuse")
	}
	if f["own router"].Reused != 3 || f["family router"].Reused != 3 || f["two groups"].Reused != 3 || f["partner"].Reused != 2 {
		t.Errorf("reuse: %+v", r.Findings)
	}
	if f["own router"].Weak || f["own router"].Bits < WeakBits {
		t.Errorf("strong reused password: %+v", f["own router"])
	}
	if len(r.Groups) != 2 || len(r.Groups[0]) != 3 || len(r.Groups[1]) != 2 {
		t.Fatalf("groups: %+v", r.Groups)
	}
	if r.Groups[0][0].Title != "own router" || r.Groups[0][1].Vault != vaultB || r.Groups[1][0].Title != "two groups" {
		t.Errorf("group order: %+v", r.Groups)
	}
	if r.Items != 7 || r.Passwords != 10 {
		t.Errorf("counts: %d items, %d passwords", r.Items, r.Passwords)
	}
	if !r.Problems() || r.Count((*Finding).Problem) != 5 {
		t.Errorf("problems: %d", r.Count((*Finding).Problem))
	}
	// Exactly WeakBits is not weak.
	edge := Check(context.Background(), []Input{login(1, "x", strings.Repeat("pAssword", 5)+"password")}, Options{Now: now})
	if len(edge.Findings) != 0 {
		t.Errorf("50 bits reported: %+v", edge.Findings)
	}
	// The weakest password decides Bits.
	two := Check(context.Background(), []Input{login(1, "x", strong, "aB3$xY7!")}, Options{Now: now})
	if two.Findings[0].Bits != 49 || !two.Findings[0].Weak {
		t.Errorf("weakest: %+v", two.Findings[0])
	}
}

func TestCheckAge(t *testing.T) { // HE-27
	item := func(id byte, changed uint64, pws ...string) Input {
		x := login(id, fmt.Sprint(id), pws...)
		x.Plain.PwChanged = changed
		return x
	}
	in := []Input{
		item(1, now-OldAfter, strong+"1"),
		item(2, now-OldAfter+1, strong+"2"),
		item(3, 0, strong+"3"),
		item(4, now+10, strong+"4"),
		item(5, now-2*OldAfter),
		item(7, now-2*OldAfter, strong+"7"),
		item(6, now, strong+"6"),
	}
	r := Check(context.Background(), in, Options{Now: now})
	f := findings(r)
	f1, f7 := f["1"], f["7"]
	if len(r.Findings) != 2 || !f1.Old || f1.AgeDays != 365 || f1.Problem() || !f7.Old || f7.AgeDays != 730 {
		t.Fatalf("old: %+v", r.Findings)
	}
	if r.Problems() {
		t.Fatal("an old password is a problem")
	}
	young := item(2, now-OldAfter+1, "password")
	if g := Check(context.Background(), []Input{young}, Options{Now: now}).Findings[0]; g.Old || g.AgeDays != 364 {
		t.Fatalf("young: %+v", g)
	}
	future := item(4, now+10, "password")
	if g := Check(context.Background(), []Input{future}, Options{Now: now}).Findings[0]; g.Old || g.AgeDays != 0 {
		t.Fatalf("future: %+v", g)
	}
}

func TestCheckHints(t *testing.T) { // HE-28
	sites, err := ParseSites([]byte("both.example.org passkey,totp\npk.example.org passkey\ntotp.example.org totp\n"))
	if err != nil {
		t.Fatal(err)
	}
	withURL := func(id byte, title, url string) Input {
		x := login(id, title)
		x.Plain.URLs = []string{"https://unrelated.example.net", url}
		return x
	}
	hasTOTP := withURL(3, "has totp", "https://both.example.org")
	hasTOTP.Plain.TOTP = &items.TOTP{Secret: []byte{1}}
	hasKey := withURL(4, "has passkey", "https://both.example.org")
	hasKey.Plain.Passkey = &items.Passkey{CredentialID: []byte{1}, RPID: "both.example.org", UserHandle: []byte{1},
		PrivateKey: []byte{1}}
	apiKey := withURL(6, "api", "https://both.example.org")
	apiKey.Plain.Type = items.TypeAPIKey
	in := []Input{
		withURL(1, "both", "https://login.both.example.org/x"),
		withURL(2, "pk", "pk.example.org"),
		hasTOTP,
		hasKey,
		withURL(5, "none", "https://example.org"),
		apiKey,
		withURL(7, "totp only", "totp.example.org"),
	}
	r := Check(context.Background(), in, Options{Now: now, Sites: sites})
	f := findings(r)
	want := map[string][2]bool{"both": {true, true}, "pk": {false, true}, "has totp": {false, true},
		"has passkey": {true, false}, "totp only": {true, false}}
	if len(r.Findings) != len(want) {
		t.Fatalf("findings: %+v", r.Findings)
	}
	for title, w := range want {
		g := f[title]
		if g.TOTP != w[0] || g.Passkey != w[1] || g.Problem() || g.Bits != 0 || g.Weak {
			t.Errorf("%s: %+v", title, g)
		}
	}
	if n := len(Check(context.Background(), in, Options{Now: now}).Findings); n != 0 {
		t.Fatalf("hints without a list: %d", n)
	}
}

func TestCheckLeak(t *testing.T) { // HE-15…HE-25
	in := []Input{
		login(1, "exposed", "hunter2-"+strong, "password"),
		login(2, "clean", strong),
		login(3, "same prefix twice", strong),
	}
	fr := &fakeRange{counts: map[string]uint64{"hunter2-" + strong: 7, "password": 9_999_999}}
	cache := openTest(t, nil)
	r := Check(context.Background(), in, Options{Now: now, Fetcher: fr, Cache: cache})
	f := findings(r)
	if r.Leak != LeakChecked || r.LeakErr != nil || r.Checked != 4 {
		t.Fatalf("leak: %+v", r)
	}
	if f["exposed"].Exposed != 9_999_999 || f["clean"].Exposed != 0 {
		t.Fatalf("exposed: %+v", r.Findings)
	}
	want := []string{prefixOf("hunter2-" + strong), prefixOf("password"), prefixOf(strong)}
	slices.Sort(want)
	if !slices.Equal(fr.asked, want) {
		t.Fatalf("asked %v, want %v (ascending, each prefix once)", fr.asked, want)
	}
	if cache.Len() != 3 {
		t.Fatalf("cache: %d", cache.Len())
	}
	// A second run answers from the cache and asks nothing.
	fr.asked = nil
	r = Check(context.Background(), in, Options{Now: now + 1, Fetcher: fr, Cache: cache})
	if len(fr.asked) != 0 || findings(r)["exposed"].Exposed != 9_999_999 || r.Checked != 4 {
		t.Fatalf("cached run: asked %v, %+v", fr.asked, r)
	}
	// After the TTL it asks again.
	r = Check(context.Background(), in, Options{Now: now + PwnedTTL, Fetcher: fr})
	if len(fr.asked) != 3 || r.Leak != LeakChecked {
		t.Fatalf("expired run: asked %v", fr.asked)
	}
	// Off wins over a fetcher; no fetcher skips; both leave the counts unknown.
	cache.SetOff(true)
	fr.asked = nil
	if r := Check(context.Background(), in, Options{Now: now, Fetcher: fr, Cache: cache}); r.Leak != LeakOff || r.Checked != 0 ||
		len(fr.asked) != 0 || findings(r)["exposed"].Exposed != 0 {
		t.Fatalf("off: %+v", r)
	}
	if r := Check(context.Background(), in, Options{Now: now, Cache: openTest(t, nil)}); r.Leak != LeakSkipped {
		t.Fatalf("skipped: %+v", r)
	}
}

// TestLeakOrder: the prefixes are asked in ascending order, each once (HE-16).
func TestLeakOrder(t *testing.T) {
	var in []Input
	for i := range 10 {
		in = append(in, login(byte(i), fmt.Sprint(i), fmt.Sprintf("%s-%d", strong, i)))
	}
	fr := &fakeRange{}
	Check(context.Background(), in, Options{Now: now, Fetcher: fr})
	if len(fr.asked) != 10 || !slices.IsSorted(fr.asked) {
		t.Fatalf("asked %v", fr.asked)
	}
}

// TestCheckLeakFailures: a failing or invalid response stops the check at that prefix; what was known before is
// kept, nothing after it is reported as safe (HE-23).
func TestCheckLeakFailures(t *testing.T) {
	pws := []string{"password", "123456", strong, "hunter2-" + strong}
	slices.SortFunc(pws, func(a, b string) int { return strings.Compare(prefixOf(a), prefixOf(b)) })
	var in []Input
	for i, pw := range pws {
		in = append(in, login(byte(i), pw, pw))
	}
	counts := map[string]uint64{"password": 5, "123456": 6, strong: 0, "hunter2-" + strong: 8}
	errNet := errors.New("network down")
	for _, tc := range []struct {
		name string
		fr   *fakeRange
		want error
	}{
		{"error", &fakeRange{counts: counts, fail: map[string]error{prefixOf(pws[2]): errNet}}, errNet},
		{"invalid", &fakeRange{counts: counts, bodies: map[string]string{prefixOf(pws[2]): "garbage"}}, ErrRange},
		{"empty", &fakeRange{counts: counts, bodies: map[string]string{prefixOf(pws[2]): ""}}, ErrRange},
	} {
		cache := openTest(t, nil)
		r := Check(context.Background(), in, Options{Now: now, Fetcher: tc.fr, Cache: cache})
		if r.Leak != LeakIncomplete || !errors.Is(r.LeakErr, tc.want) || r.Checked != 2 || len(tc.fr.asked) != 3 {
			t.Fatalf("%s: %+v asked %v", tc.name, r, tc.fr.asked)
		}
		f := findings(r)
		if f[pws[0]].Exposed != counts[pws[0]] || f[pws[1]].Exposed != counts[pws[1]] || f[pws[3]].Exposed != 0 {
			t.Fatalf("%s: counts %+v", tc.name, r.Findings)
		}
		if cache.Len() != 2 {
			t.Fatalf("%s: cached %d", tc.name, cache.Len())
		}
	}
}

// TestCheckWays (HE-28a): the hints about the ways to sign in that the user documented.
func TestCheckWays(t *testing.T) {
	sites, err := ParseSites([]byte("both.example.org passkey,totp\n"))
	if err != nil {
		t.Fatal(err)
	}
	const key, passkey, push, phone = items.SignInSecurityKey, items.SignInPasskey, items.SignInPush, items.SignInPhone
	way := func(kind, where string) items.SignIn { return items.SignIn{Kind: kind, Where: where} }
	for _, c := range []struct {
		name          string
		totp, passkey bool // in the item
		ways          []items.SignIn
		want          Finding
		only          string
	}{
		{"none", false, false, nil, Finding{TOTP: true, Passkey: true}, ""},
		{"one key", false, false, []items.SignIn{way(key, "A")}, Finding{Passkey: true, OneWay: true}, "A"},
		{"two ways on one key", false, false, []items.SignIn{way(key, "A"), way(passkey, "A")}, Finding{OneWay: true}, "A"},
		{"one key spelled twice", false, false, []items.SignIn{way(key, "Key A"), way(passkey, "key a")}, Finding{OneWay: true}, "Key A"},
		{"two keys", false, false, []items.SignIn{way(passkey, "A"), way(passkey, "B")}, Finding{}, ""},
		{"back to the first", false, false, []items.SignIn{way(passkey, "A"), way(key, "B"), way(key, "A")}, Finding{}, ""},
		{"no places", false, false, []items.SignIn{way(push, ""), way(key, "")}, Finding{Passkey: true}, ""},
		{"no place", false, false, []items.SignIn{way(push, "")}, Finding{Passkey: true, OneWay: true}, "push"},
		{"codes in the item", true, false, []items.SignIn{way(passkey, "A")}, Finding{}, ""},
		{"passkey in the item", false, true, []items.SignIn{way(items.SignInTOTP, "A")}, Finding{}, ""},
		{"passkey in the item and on a key", false, true, []items.SignIn{way(passkey, "A")}, Finding{}, ""},
		{"both in the item", true, true, []items.SignIn{way(passkey, "A")}, Finding{}, ""},
		{"text messages", false, false, []items.SignIn{way(phone, "phone"), way(key, "A")}, Finding{Passkey: true, WeakWay: true}, ""},
		{"mail", false, false, []items.SignIn{way(items.SignInEmail, ""), way(items.SignInCodes, "")},
			Finding{TOTP: true, Passkey: true, WeakWay: true}, ""},
	} {
		x := login(1, c.name)
		x.Plain.URLs, x.Plain.SignIn = []string{"https://both.example.org"}, c.ways
		if c.totp {
			x.Plain.TOTP = &items.TOTP{Secret: []byte{1}}
		}
		if c.passkey {
			x.Plain.Passkey = &items.Passkey{CredentialID: []byte{1}, RPID: "both.example.org", UserHandle: []byte{1}, PrivateKey: []byte{1}}
		}
		got := findings(Check(context.Background(), []Input{x}, Options{Now: now, Sites: sites}))[c.name]
		got.Ref = Ref{}
		if got != c.want || OnlyPlace(x.Plain) != c.only {
			t.Errorf("%s: %+v, only %q", c.name, got, OnlyPlace(x.Plain))
		}
	}
}

func TestFindingKinds(t *testing.T) {
	for _, tc := range []struct {
		f             Finding
		problem, hint bool
	}{
		{Finding{}, false, false},
		{Finding{Exposed: 1}, true, false},
		{Finding{Exposed: 7}, true, false},
		{Finding{Reused: 2}, true, false},
		{Finding{Reused: 3}, true, false},
		{Finding{Weak: true}, true, false},
		{Finding{Old: true}, false, true},
		{Finding{TOTP: true}, false, true},
		{Finding{Passkey: true}, false, true},
		{Finding{OneWay: true}, false, true},
		{Finding{WeakWay: true}, false, true},
	} {
		if tc.f.Problem() != tc.problem || hint(&tc.f) != tc.hint {
			t.Errorf("%+v", tc.f)
		}
	}
}

// TestReuseProperty: two items are in one group exactly when they share a password value (HE-14).
func TestReuseProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(1, 12).Draw(rt, "n")
		var in []Input
		pws := make([][]string, n)
		for i := range n {
			pws[i] = rapid.SliceOfN(rapid.SampledFrom([]string{"a", "b", "c", "d"}), 1, 3).Draw(rt, "pws")
			in = append(in, login(byte(i), fmt.Sprint(i), pws[i]...))
		}
		r := Check(context.Background(), in, Options{Now: now})
		together := map[[2]int]bool{}
		for _, g := range r.Groups {
			for _, a := range g {
				for _, b := range g {
					together[[2]int{int(a.Item[0]), int(b.Item[0])}] = true
				}
			}
		}
		for i := range n {
			for j := range n {
				share := false
				for _, p := range pws[i] {
					share = share || slices.Contains(pws[j], p)
				}
				if i != j && share != together[[2]int{i, j}] {
					rt.Fatalf("items %d and %d: share %v, grouped %v", i, j, share, together[[2]int{i, j}])
				}
			}
		}
	})
}

// TestCheckNoBreachCheck (spec 13 PO-2 breach_check): an item excluded by its org's policy causes no range query and
// is not reported as exposed; its weakness and reuse are still found.
func TestCheckNoBreachCheck(t *testing.T) {
	org := login(1, "org", "password")
	org.NoBreachCheck = true
	fr := &fakeRange{counts: map[string]uint64{"password": 9}}
	r := Check(context.Background(), []Input{org, login(2, "own", strong)}, Options{Now: now, Fetcher: fr})
	if slices.Contains(fr.asked, prefixOf("password")) {
		t.Fatal("range query for an excluded password")
	}
	f := findings(r)["org"]
	if f.Exposed != 0 || !f.Weak || r.Leak != LeakChecked {
		t.Fatalf("%+v %v", f, r.Leak)
	}
}

// TestKeptStrength (HE-11): the caller's estimate takes the place of the computation, and only for an item with a password.
func TestKeptStrength(t *testing.T) {
	a, b := login(1, "a", strong, "password"), login(2, "b", "")
	if got, want := Strength(a.Plain), Estimate("password"); got != want {
		t.Fatalf("strength %v, want %v", got, want)
	}
	want := Check(context.Background(), []Input{a, b}, Options{Now: now})
	var calls atomic.Int64
	kept := func(x Input) Input {
		x.Strength = func() float64 { calls.Add(1); return Strength(x.Plain) }
		return x
	}
	if got := Check(context.Background(), []Input{kept(a), kept(b)}, Options{Now: now}); !reflect.DeepEqual(got, want) || calls.Load() != 1 {
		t.Fatalf("%+v, want %+v, %d calls", got, want, calls.Load())
	}
}
