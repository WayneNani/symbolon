package attestation

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	l, s := scenario{}.build(t)
	k := testKeys()
	root := newCert(t, caTemplate("Root"), nil, k.root.Public(), k.root)
	root2 := newCert(t, caTemplate("Root 2"), nil, k.root2.Public(), k.root2)
	notCA := caTemplate("Not CA")
	notCA.IsCA = false
	leafRoot := newCert(t, notCA, nil, k.root2.Public(), k.root2)
	noBC := caTemplate("No basic constraints")
	noBC.IsCA, noBC.BasicConstraintsValid = false, false
	noBCRoot := newCert(t, noBC, nil, k.root2.Public(), k.root2)
	good := listEntry{AAGUID: hex.EncodeToString(testAAGUID), Model: testModel, Roots: []string{ref(root)}}
	with := func(mod func(*listEntry)) listEntry { e := good; mod(&e); return e }
	other := with(func(e *listEntry) { e.AAGUID = strings.Repeat("0", 32) })
	goodJSON, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	const head = `{"version":1,"sources":[],"entries":`
	src := func(url, hash string) string {
		return `{"version":1,"sources":[{"url":"` + url + `","sha256":"` + hash + `"}],"entries":[]}`
	}
	const okURL = "https://vendor.example/ca-certs.txt"
	okHash := strings.Repeat("aB", 32)
	cases := []struct {
		name string
		json string
		want error // nil: parses
	}{
		{"empty", head + `[]}`, nil},
		{"only version", `{"version":1}`, nil},
		{"empty roots", `{"version":1,"sources":[],"roots":{},"entries":[]}`, nil},
		{"one source", src(okURL, okHash), nil},
		{"source with port and query", src("https://vendor.example:8443/a?b=c", okHash), nil},
		{"two sources, one entry", `{"version":1,"sources":[{"url":"` + okURL + `","sha256":"` + okHash + `"},` +
			`{"url":"` + okURL + `.sig","sha256":"` + okHash + `"}],"roots":{"` + ref(root) + `":"` + b64(root) + `"},` +
			`"entries":[` + string(goodJSON) + `]}`, nil},
		{"not JSON", `{`, errListJSON},
		{"empty input", ``, errListJSON},
		{"trailing data", head + `[]} {}`, errListJSON},
		{"trailing garbage", head + `[]}x`, errListJSON},
		{"unknown field", `{"version":1,"nextUpdate":"2027-01-01"}`, errListJSON},
		{"roots not a map", `{"version":1,"roots":[]}`, errListJSON},
		{"unknown source field", `{"version":1,"sources":[{"url":"","sha256":"","sig":""}]}`, errListJSON},
		{"unknown entry field", head + `[{"aaguid":"","status":"REVOKED"}]}`, errListJSON},
		{"wrong type", `{"version":"1"}`, errListJSON},
		{"version missing", `{"entries":[]}`, errListVersion},
		{"version 2", `{"version":2}`, errListVersion},
		{"entries without sources", head + `[` + string(goodJSON) + `]}`, errListSources},
		{"entries without sources field", `{"version":1,"entries":[` + string(goodJSON) + `]}`, errListSources},
		{"source sftp", src("sftp://vendor.example/ca-certs.txt", okHash), errListURL},
		{"source http", src("http://vendor.example/ca-certs.txt", okHash), errListURL},
		{"source without scheme", src("vendor.example/ca-certs.txt", okHash), errListURL},
		{"source without host", src("https:///ca-certs.txt", okHash), errListURL},
		{"source opaque", src("https:vendor.example", okHash), errListURL},
		{"source url empty", src("", okHash), errListURL},
		{"source url malformed", src("https://vendor.example/%zz", okHash), errListURL},
		{"source hash empty", src(okURL, ""), errListHash},
		{"source hash short", src(okURL, strings.Repeat("ab", 31)), errListHash},
		{"source hash long", src(okURL, strings.Repeat("ab", 33)), errListHash},
		{"source hash odd length", src(okURL, strings.Repeat("ab", 32)+"a"), errListHash},
		{"source hash not hex", src(okURL, strings.Repeat("zz", 32)), errListHash},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.json))
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("Parse = %v, want %v", err, tc.want)
			}
		})
	}

	notCert := []byte{0x30, 0x00}
	notCertKey := sha256.Sum256(notCert)
	upper := strings.ToUpper(ref(root))
	entryCases := []struct {
		name    string
		roots   map[string]string // nil: root
		entries []listEntry
		want    error
	}{
		{"two entries", nil, []listEntry{good, other}, nil},
		{"two roots", rootsOf(root, root2), []listEntry{with(func(e *listEntry) { e.Roots = append(e.Roots, ref(root2)) })}, nil},
		{"roots on separate entries", rootsOf(root, root2), []listEntry{good, with(func(e *listEntry) {
			e.AAGUID, e.Roots = other.AAGUID, []string{ref(root2)}
		})}, nil},
		{"root referenced twice", nil, []listEntry{with(func(e *listEntry) { e.Roots = append(e.Roots, ref(root)) })}, nil},
		{"duplicate aaguid", nil, []listEntry{good, good}, errListDup},
		{"duplicate aaguid in other case", nil, []listEntry{good, with(func(e *listEntry) { e.AAGUID = strings.ToUpper(e.AAGUID) })}, errListDup},
		{"aaguid short", nil, []listEntry{with(func(e *listEntry) { e.AAGUID = e.AAGUID[:30] })}, errListAAGUID},
		{"aaguid long", nil, []listEntry{with(func(e *listEntry) { e.AAGUID += "00" })}, errListAAGUID},
		{"aaguid not hex", nil, []listEntry{with(func(e *listEntry) { e.AAGUID = strings.Repeat("g", 32) })}, errListAAGUID},
		{"aaguid with dashes", nil, []listEntry{with(func(e *listEntry) { e.AAGUID = "cb69481e-8ff7-4039-93ec-0a2729a154" })}, errListAAGUID},
		{"model empty", nil, []listEntry{with(func(e *listEntry) { e.Model = "" })}, errListModel},
		{"no roots", nil, []listEntry{with(func(e *listEntry) { e.Roots = nil })}, errListNoRoots},
		{"unknown root", nil, []listEntry{with(func(e *listEntry) { e.Roots = []string{ref(root2)} })}, errListRootRef},
		{"second root unknown", nil, []listEntry{with(func(e *listEntry) { e.Roots = append(e.Roots, ref(root2)) })}, errListRootRef},
		{"reference in upper case", nil, []listEntry{with(func(e *listEntry) { e.Roots = []string{upper} })}, errListRootRef},
		{"root by base64", nil, []listEntry{with(func(e *listEntry) { e.Roots = []string{b64(root)} })}, errListRootRef},
		{"no roots at all", map[string]string{}, []listEntry{good}, errListRootRef},
		{"root unused", rootsOf(root, root2), []listEntry{good}, errListUnused},
		{"root without entries", nil, nil, errListUnused},
		{"root key of another root", map[string]string{ref(root2): b64(root)}, []listEntry{good}, errListRootKey},
		{"root key in upper case", map[string]string{upper: b64(root)}, []listEntry{good}, errListRootKey},
		{"root key above the hash", map[string]string{strings.Repeat("f", 64): b64(root)}, []listEntry{good}, errListRootKey},
		{"root key empty", map[string]string{"": b64(root)}, []listEntry{good}, errListRootKey},
		{"root not base64", map[string]string{ref(root): "!!!"}, []listEntry{good}, errListBase64},
		{"root base64url", map[string]string{ref(root): "-_-_"}, []listEntry{good}, errListBase64},
		{"root not a certificate", map[string]string{hex.EncodeToString(notCertKey[:]): "MAA="}, []listEntry{good}, errListCert},
		{"root not CA", rootsOf(root, leafRoot), []listEntry{good}, errListCA},
		{"root without basic constraints", rootsOf(root, noBCRoot), []listEntry{good}, errListCA},
		{"root is an attestation leaf", rootsOf(root, scenarioLeaf(t)), []listEntry{good}, errListCA},
	}
	for _, tc := range entryCases {
		t.Run(tc.name, func(t *testing.T) {
			roots := tc.roots
			if roots == nil {
				roots = rootsOf(root)
			}
			_, err := Parse(listJSON(t, roots, tc.entries...))
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("Parse = %v, want %v", err, tc.want)
			}
		})
	}

	// A parsed list holds every entry with its model and roots.
	if r := l.Check(s, testNow); !r.Confirmed {
		t.Fatalf("Check = %+v", r)
	}
	l2 := mustList(t, listJSON(t, rootsOf(root), good, other))
	if len(l2.entries) != 2 {
		t.Fatalf("entries = %d", len(l2.entries))
	}
	e, ok := l2.lookup(testAAGUID)
	if !ok || e.model != testModel || !e.roots.Equal(poolOf(root)) {
		t.Fatalf("entry = %+v, %v", e, ok)
	}
}

func scenarioLeaf(t *testing.T) *x509.Certificate {
	t.Helper()
	var leaf *x509.Certificate
	scenario{x5c: func(f *fixture) [][]byte { leaf = f.leaf; return [][]byte{f.leaf.Raw} }}.build(t)
	return leaf
}

func TestEmbedded(t *testing.T) {
	if _, err := Parse(rootsJSON); err != nil {
		t.Fatalf("roots.json does not parse: %v", err)
	}
	l := Embedded()
	if l == nil || l.entries == nil || Embedded() != l {
		t.Fatalf("Embedded = %+v, want the parsed roots.json once", l)
	}
	if e := orEmpty([]byte("{")); e == nil || e.entries != nil {
		t.Fatalf("orEmpty of a broken list = %+v, want the zero list", e)
	}
	// The generated list (scripts/attestation-roots.sh): Yubico's models; a chain of another root that claims a
	// Yubico AAGUID is not confirmed.
	if len(l.entries) < 70 || l.Model(testAAGUID) != "YubiKey 5 Series" { // testAAGUID is a YubiKey 5's
		t.Fatalf("embedded list: %d entries, model %q", len(l.entries), l.Model(testAAGUID))
	}
	_, s := scenario{}.build(t)
	if r := l.Check(s, testNow); r.Confirmed || r.Reason != errChain.Error() {
		t.Fatalf("a foreign chain with a Yubico AAGUID: %+v", r)
	}
}

func TestModel(t *testing.T) {
	k := testKeys()
	root := newCert(t, caTemplate("Root"), nil, k.root.Public(), k.root)
	l := mustList(t, listJSON(t, rootsOf(root),
		listEntry{AAGUID: hex.EncodeToString(testAAGUID), Model: testModel, Roots: []string{ref(root)}},
		listEntry{AAGUID: strings.Repeat("0", 32), Model: "Other Key", Roots: []string{ref(root)}}))
	unlisted := append([]byte{}, testAAGUID...)
	unlisted[15] ^= 1
	for _, tc := range []struct {
		name   string
		l      *List
		aaguid []byte
		want   string
	}{
		{"listed", l, testAAGUID, testModel},
		{"zero AAGUID listed", l, make([]byte, 16), "Other Key"},
		{"unlisted", l, unlisted, ""},
		{"15 bytes", l, testAAGUID[:15], ""},
		{"17 bytes", l, append(append([]byte{}, testAAGUID...), 0), ""},
		{"nil AAGUID", l, nil, ""},
		{"nil list", nil, testAAGUID, ""},
		{"zero list", &List{}, testAAGUID, ""},
	} {
		if got := tc.l.Model(tc.aaguid); got != tc.want {
			t.Errorf("%s: Model = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestMustMode(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("mustMode did not panic on an error")
		}
	}()
	mustMode(decMode, errListJSON)
}

func poolOf(cs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range cs {
		p.AddCert(c)
	}
	return p
}
