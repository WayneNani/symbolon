package attestation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Test PKI: a root (optionally an intermediate) and a leaf, made at run time; the RSA keys come from testdata
// because generating them is slow.

var (
	testNow    = time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	testAAGUID = mustHex("cb69481e8ff7403993ec0a2729a154a8")
	testModel  = "Test Key 5"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type testKeySet struct {
	root, root2, inter, p256, p384, ed25519, rsa2048, rsa4096, rsa4104 crypto.Signer
}

var testKeys = sync.OnceValue(func() testKeySet {
	return testKeySet{
		root:    ecKey(elliptic.P256()),
		root2:   ecKey(elliptic.P256()),
		inter:   ecKey(elliptic.P384()),
		p256:    ecKey(elliptic.P256()),
		p384:    ecKey(elliptic.P384()),
		ed25519: edKey(),
		rsa4096: pemKey("testdata/rsa4096.pem"),
		rsa2048: pemKey("testdata/rsa2048.pem"),
		rsa4104: pemKey("testdata/rsa4104.pem"),
	}
})

func ecKey(c elliptic.Curve) crypto.Signer {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// edKey makes an Ed25519 key through PKCS #8 (RFC 8410), as crypto/ed25519 is reserved to core/crypto.
func edKey() crypto.Signer {
	der := append(mustHex("302e020100300506032b657004220420"), make([]byte, 32)...)
	if _, err := rand.Read(der[16:]); err != nil {
		panic(err)
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		panic(err)
	}
	return k.(crypto.Signer)
}

func pemKey(path string) crypto.Signer {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	blk, _ := pem.Decode(b)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		panic(err)
	}
	return k.(crypto.Signer)
}

var serial atomic.Int64

func newCert(t testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(serial.Add(1))
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func caTemplate(cn string) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test Vendor"}},
		NotBefore:             testNow.AddDate(-1, 0, 0),
		NotAfter:              testNow.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

func aaguidExt(value []byte) pkix.Extension {
	return pkix.Extension{Id: oidAAGUID, Value: value}
}

func octets(b []byte) []byte {
	der, err := asn1.Marshal(b)
	if err != nil {
		panic(err)
	}
	return der
}

func leafTemplate() *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{
			CommonName:         "Test Attestation",
			Organization:       []string{"Test Vendor"},
			OrganizationalUnit: []string{leafOU},
			Country:            []string{"DE"},
		},
		NotBefore:             testNow.AddDate(-1, 0, 0),
		NotAfter:              testNow.AddDate(5, 0, 0),
		BasicConstraintsValid: true,
		ExtraExtensions:       []pkix.Extension{aaguidExt(octets(testAAGUID))},
	}
}

// fixture is a built scenario: the certificates and keys, available to the hooks that run after them.
type fixture struct {
	root, root2, inter, leaf *x509.Certificate
	rootKey                  crypto.Signer
	authData, sig            []byte
}

// scenario describes one Check case; zero fields take the defaults of a valid ES256 attestation without
// intermediate.
type scenario struct {
	fmt       string
	alg       int64
	leafKey   crypto.Signer
	signKey   crypto.Signer
	inter     bool
	rootTmpl  func(*x509.Certificate)
	interTmpl func(*x509.Certificate)
	leafTmpl  func(*x509.Certificate)
	authData  func([]byte) []byte
	cdh       []byte
	sig       func([]byte) []byte
	x5c       func(*fixture) [][]byte
	stmt      func(map[string]any)
	rawStmt   func(*fixture, map[string]any) []byte
	listID    []byte
	listRoot  func(*fixture) *x509.Certificate
}

func (sc scenario) defaults() scenario {
	k := testKeys()
	if sc.fmt == "" {
		sc.fmt = fmtPacked
	}
	if sc.alg == 0 {
		sc.alg = -7
	}
	if sc.leafKey == nil {
		sc.leafKey = k.p256
	}
	if sc.signKey == nil {
		sc.signKey = sc.leafKey
	}
	if sc.cdh == nil {
		h := sha256.Sum256([]byte(`{"type":"webauthn.create"}`))
		sc.cdh = h[:]
	}
	if sc.listID == nil {
		sc.listID = testAAGUID
	}
	return sc
}

func testAuthData() []byte {
	rp := sha256.Sum256([]byte("example.test"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, 0x45, 0, 0, 0, 1) // UP UV AT, signCount 1
	ad = append(ad, testAAGUID...)
	ad = append(ad, 0, 4, 1, 2, 3, 4)   // credential id
	return append(ad, 0xa1, 0x01, 0x02) // stands in for the COSE key
}

// sign signs msg as a key does for alg (unknown algorithms hash with SHA-256).
func sign(t testing.TB, k crypto.Signer, alg int64, msg []byte) []byte {
	t.Helper()
	var digest []byte
	var h crypto.Hash
	switch alg {
	case -8:
		digest, h = msg, crypto.Hash(0)
	case -35:
		d := sha512.Sum384(msg)
		digest, h = d[:], crypto.SHA384
	default:
		d := sha256.Sum256(msg)
		digest, h = d[:], crypto.SHA256
	}
	sig, err := k.Sign(rand.Reader, digest, h)
	if err != nil {
		// The key cannot sign for alg (a mismatch case): any signature does, Check must refuse the pair.
		return make([]byte, 64)
	}
	return sig
}

func (sc scenario) build(t testing.TB) (*List, Statement) {
	t.Helper()
	sc = sc.defaults()
	k := testKeys()
	f := &fixture{rootKey: k.root}
	rt := caTemplate("Test Root")
	if sc.rootTmpl != nil {
		sc.rootTmpl(rt)
	}
	f.root = newCert(t, rt, nil, k.root.Public(), k.root)
	f.root2 = newCert(t, caTemplate("Other Root"), nil, k.root2.Public(), k.root2)
	issuer, issuerKey := f.root, k.root
	if sc.inter {
		it := caTemplate("Test Intermediate")
		if sc.interTmpl != nil {
			sc.interTmpl(it)
		}
		f.inter = newCert(t, it, f.root, k.inter.Public(), k.root)
		issuer, issuerKey = f.inter, k.inter
	}
	lt := leafTemplate()
	if sc.leafTmpl != nil {
		sc.leafTmpl(lt)
	}
	f.leaf = newCert(t, lt, issuer, sc.leafKey.Public(), issuerKey)

	f.authData = testAuthData()
	if sc.authData != nil {
		f.authData = sc.authData(f.authData)
	}
	msg := append(append([]byte{}, f.authData...), sc.cdh...) // authenticatorData ‖ clientDataHash
	f.sig = sign(t, sc.signKey, sc.alg, msg)
	if sc.sig != nil {
		f.sig = sc.sig(f.sig)
	}
	x5c := [][]byte{f.leaf.Raw}
	if sc.inter {
		x5c = append(x5c, f.inter.Raw)
	}
	if sc.x5c != nil {
		x5c = sc.x5c(f)
	}
	m := map[string]any{"alg": sc.alg, "sig": f.sig, "x5c": x5c}
	if sc.stmt != nil {
		sc.stmt(m)
	}
	var stmt []byte
	if sc.rawStmt != nil {
		stmt = sc.rawStmt(f, m)
	} else {
		var err error
		if stmt, err = cbor.Marshal(m); err != nil {
			t.Fatal(err)
		}
	}
	root := f.root
	if sc.listRoot != nil {
		root = sc.listRoot(f)
	}
	l := mustList(t, listJSON(t, rootsOf(root), listEntry{
		AAGUID: hex.EncodeToString(sc.listID), Model: testModel, Roots: []string{ref(root)},
	}))
	return l, Statement{Fmt: sc.fmt, AttStmt: stmt, AuthData: f.authData, ClientDataHash: sc.cdh}
}

func b64(c *x509.Certificate) string { return base64.StdEncoding.EncodeToString(c.Raw) }

var testSource = listSource{URL: "https://vendor.example/ca-certs.txt", SHA256: strings.Repeat("0f", 32)}

// ref is the key of a root in the list: the lowercase hex SHA-256 of its DER.
func ref(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

func rootsOf(cs ...*x509.Certificate) map[string]string {
	m := make(map[string]string, len(cs))
	for _, c := range cs {
		m[ref(c)] = b64(c)
	}
	return m
}

func listJSON(t testing.TB, roots map[string]string, entries ...listEntry) []byte {
	t.Helper()
	b, err := json.Marshal(listFile{Version: 1, Sources: []listSource{testSource}, Roots: roots, Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustList(t testing.TB, b []byte) *List {
	t.Helper()
	l, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// v1Leaf re-issues the leaf of f as an X.509v1 certificate (no version field, no extensions), signed by the root.
func v1Leaf(t testing.TB, f *fixture) []byte {
	t.Helper()
	type validity struct{ NotBefore, NotAfter time.Time }
	alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}} // ecdsa-with-SHA256
	tbs, err := asn1.Marshal(struct {
		Serial   *big.Int
		Alg      pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity validity
		Subject  asn1.RawValue
		SPKI     asn1.RawValue
	}{big.NewInt(99), alg, asn1.RawValue{FullBytes: f.root.RawSubject},
		validity{f.leaf.NotBefore.UTC(), f.leaf.NotAfter.UTC()}, asn1.RawValue{FullBytes: f.leaf.RawSubject},
		asn1.RawValue{FullBytes: f.leaf.RawSubjectPublicKeyInfo}})
	if err != nil {
		t.Fatal(err)
	}
	sig := sign(t, f.rootKey, -7, tbs)
	der, err := asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, alg, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// dupAlgStmt encodes the statement with the key "alg" twice.
func dupAlgStmt(_ *fixture, m map[string]any) []byte {
	out := []byte{0xa4}
	for _, v := range []any{"alg", m["alg"], "alg", m["alg"], "sig", m["sig"], "x5c", m["x5c"]} {
		b, err := cbor.Marshal(v)
		if err != nil {
			panic(err)
		}
		out = append(out, b...)
	}
	return out
}
