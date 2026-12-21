package josediff

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/internal/broker"
)

// The expectations of every verifier: one issuer, one client (the broker's audience), one nonce and a fixed clock.
const (
	issuer   = "https://idp.example"
	clientID = "symbolon-client"
	nonce    = "n-0123456789abcdef"
	now      = int64(1_800_000_000)
	skew     = int64(oidc.Skew)
)

// signer is a private key and the JWS algorithm it signs with.
type signer struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

// sign signs the signing input with alg: RS256, RS512, PS256 (RSA), ES256, ES256-DER (an ASN.1 signature instead of
// r ‖ s), ES384 (EC of the key's curve).
func (s *signer) sign(alg, input string) []byte {
	switch alg {
	case "RS256", "RS512", "PS256":
		h, hash := digest(alg, input)
		var sig []byte
		var err error
		if alg == "PS256" {
			sig, err = rsa.SignPSS(rand.Reader, s.rsa, hash, h, nil)
		} else {
			sig, err = rsa.SignPKCS1v15(nil, s.rsa, hash, h)
		}
		if err != nil {
			panic(err)
		}
		return sig
	case "ES256-DER":
		h := sha256.Sum256([]byte(input))
		sig, err := ecdsa.SignASN1(rand.Reader, s.ec, h[:])
		if err != nil {
			panic(err)
		}
		return sig
	default: // ES256 with any curve's key, ES384
		h, _ := digest(alg, input)
		r, ss, err := ecdsa.Sign(rand.Reader, s.ec, h)
		if err != nil {
			panic(err)
		}
		size := (s.ec.Curve.Params().BitSize + 7) / 8
		return append(r.FillBytes(make([]byte, size)), ss.FillBytes(make([]byte, size))...)
	}
}

func digest(alg, input string) ([]byte, stdcrypto.Hash) {
	if strings.HasSuffix(alg, "512") {
		h := sha512.Sum512([]byte(input))
		return h[:], stdcrypto.SHA512
	}
	if strings.HasSuffix(alg, "384") {
		h := sha512.Sum384([]byte(input))
		return h[:], stdcrypto.SHA384
	}
	h := sha256.Sum256([]byte(input))
	return h[:], stdcrypto.SHA256
}

func hs256(secret []byte, input string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(input))
	return m.Sum(nil)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// compact builds header.payload.signature with the signer's signature of alg over the encoded segments.
func compact(s *signer, alg, header, payload string) string {
	in := b64([]byte(header)) + "." + b64([]byte(payload))
	return in + "." + b64(s.sign(alg, in))
}

// keys are the private keys of the main JWK set by name, generated once per test binary.
type keys struct {
	rsa2048, rsa3072, rsa4096, rsa8192, rsa1024 *signer
	ec, ec2, p384                               *signer
}

var (
	keysOnce sync.Once
	testKeys keys
)

func genRSA(bits int) *signer {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	return &signer{rsa: k}
}

func genEC(c elliptic.Curve) *signer {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		panic(err)
	}
	return &signer{ec: k}
}

// rsa8192 loads the 8192-bit test key from testdata (generating one takes about a minute).
func rsa8192() *signer {
	b, err := os.ReadFile("testdata/rsa8192.pem")
	if err != nil {
		panic(err)
	}
	blk, _ := pem.Decode(b)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		panic(err)
	}
	return &signer{rsa: k.(*rsa.PrivateKey)}
}

func allKeys() *keys {
	keysOnce.Do(func() {
		testKeys = keys{rsa2048: genRSA(2048), rsa3072: genRSA(3072), rsa4096: genRSA(4096), rsa8192: rsa8192(),
			rsa1024: genRSA(1024), ec: genEC(elliptic.P256()), ec2: genEC(elliptic.P256()), p384: genEC(elliptic.P384())}
	})
	return &testKeys
}

// jwk returns the public JWK members of a signer with kid (absent if empty) and extra members.
func jwk(s *signer, kid string, extra map[string]any) map[string]any {
	m := map[string]any{}
	if s.rsa != nil {
		m["kty"], m["n"], m["e"] = "RSA", b64(s.rsa.N.Bytes()), b64(big.NewInt(int64(s.rsa.E)).Bytes())
	} else {
		size := (s.ec.Curve.Params().BitSize + 7) / 8
		m["kty"], m["crv"] = "EC", s.ec.Curve.Params().Name
		m["x"], m["y"] = b64(s.ec.X.FillBytes(make([]byte, size))), b64(s.ec.Y.FillBytes(make([]byte, size)))
	}
	if kid != "" {
		m["kid"] = kid
	}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

func jwks(keys ...map[string]any) string { return mustJSON(map[string]any{"keys": keys}) }

// Kids of the main set.
var (
	kidLong    = strings.Repeat("k", 256)
	kidUnicode = "schlüssel-ü/ä"
)

// mainJWKS is the main JWK set: every usable key size and kid form, and keys that Symbolon skips but the libraries
// load (P-384, no kid, use enc, alg RS512, OKP).
func mainJWKS() string {
	k := allKeys()
	return jwks(
		jwk(k.rsa2048, "rsa2048", map[string]any{"use": "sig", "alg": "RS256"}),
		jwk(k.rsa3072, "rsa3072", nil),
		jwk(k.rsa4096, "rsa4096", map[string]any{"use": "sig"}),
		jwk(k.rsa8192, "rsa8192", map[string]any{"alg": "RS256"}),
		jwk(k.ec, "ec", map[string]any{"use": "sig", "alg": "ES256"}),
		jwk(k.ec2, "a", nil),
		jwk(k.rsa2048, kidLong, nil),
		jwk(k.ec, kidUnicode, nil),
		jwk(k.p384, "p384", nil),
		jwk(k.ec2, "", nil),
		jwk(k.rsa3072, "enc", map[string]any{"use": "enc"}),
		jwk(k.rsa4096, "rs512", map[string]any{"alg": "RS512"}),
		map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
	)
}

// verdict is the outcome of one verifier: accepted or not, and for an accepted token the claims compared between
// the verifiers.
type verdict struct {
	ok       bool
	err      string
	sub      string
	exp, iat int64
	payload  string
}

func (v verdict) String() string {
	if !v.ok {
		return "rejected (" + v.err + ")"
	}
	return "accepted"
}

// world is one JWK set with the three verifiers: core/oidc (IP-10), the broker (BR-15…BR-21) and the libraries.
type world struct {
	ours   *oidc.KeySet
	setErr error
	broker *broker.Verifier
	lib    *gooidc.IDTokenVerifier
	libCtx context.Context
}

// staticJWKS serves a JWK set to go-oidc's RemoteKeySet without a network.
type staticJWKS []byte

func (b staticJWKS) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Request: r,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func newWorld(set string) *world { return newWorldAt(set, now-skew) }

// newWorldAt is newWorld with go-oidc's clock at libNow.
func newWorldAt(set string, libNow int64) *world {
	w := &world{}
	w.ours, w.setErr = oidc.ParseKeySet([]byte(set))
	clock := func() time.Time { return time.Unix(now, 0) }
	w.broker = &broker.Verifier{Audience: clientID, Keys: &broker.KeySets{Now: clock}, Now: clock,
		Start: time.Unix(now-86400, 0),
		Issuers: []*broker.Issuer{{Name: "idp", URL: issuer, Algorithms: []string{"RS256", "ES256"},
			MaxLifetime: 2 * time.Hour, Pinned: w.ours}}}
	w.libCtx = gooidc.ClientContext(context.Background(), &http.Client{Transport: staticJWKS(set)})
	// go-oidc checks exp without a skew; its clock runs Skew behind ours so that exp gets the skew of IP-10 and
	// BR-19 (deliberate deviation D1 in diff_test.go). nbf and iat are checked by go-jose's jwt package below.
	w.lib = gooidc.NewVerifier(issuer, gooidc.NewRemoteKeySet(w.libCtx, issuer+"/jwks"), &gooidc.Config{
		ClientID: clientID, SupportedSigningAlgs: []string{"RS256", "ES256"},
		Now: func() time.Time { return time.Unix(libNow, 0) }})
	return w
}

var (
	mainOnce  sync.Once
	mainWorld *world
)

func theMainWorld(t testing.TB) *world {
	t.Helper()
	mainOnce.Do(func() { mainWorld = newWorld(mainJWKS()) })
	if mainWorld.setErr != nil {
		t.Fatalf("main JWK set: %v", mainWorld.setErr)
	}
	return mainWorld
}

// oidcVerdict verifies with core/oidc (spec/24 IP-10).
func (w *world) oidcVerdict(raw string) verdict {
	if w.ours == nil {
		return verdict{err: "key set: " + w.setErr.Error()}
	}
	c, err := oidc.Verify(raw, w.ours, oidc.Expect{Issuer: issuer, ClientID: clientID, Nonce: nonce, Now: uint64(now)})
	if err != nil {
		return verdict{err: err.Error()}
	}
	j, _ := oidc.ParseJWS(raw)
	return verdict{ok: true, sub: c.Subject, exp: int64(c.Expiry), iat: int64(c.IssuedAt), payload: string(j.Payload)}
}

// brokerVerdict verifies with the broker (spec/22 BR-15…BR-21) against a pinned set.
func (w *world) brokerVerdict(raw string) verdict {
	if w.ours == nil {
		return verdict{err: "key set: " + w.setErr.Error()}
	}
	tok, err := w.broker.Verify(context.Background(), raw)
	if err != nil {
		return verdict{err: err.Error()}
	}
	j, _ := oidc.ParseJWS(raw)
	sub, _ := oidc.JSONString(tok.Claims["sub"])
	iat, _ := oidc.JSONInteger(tok.Claims["iat"])
	return verdict{ok: true, sub: sub, exp: tok.Exp.Unix(), iat: int64(iat), payload: string(j.Payload)}
}

// libVerdict verifies with go-oidc (signature, iss, aud, exp, nbf with its own leeway) and then go-jose's jwt
// validation with the skew of IP-10 (iss, aud, exp, nbf, iat in the future).
func (w *world) libVerdict(raw string) verdict {
	tok, err := w.lib.Verify(w.libCtx, raw)
	if err != nil {
		return verdict{err: err.Error()}
	}
	var c jwt.Claims
	if err := tok.Claims(&c); err != nil {
		return verdict{err: "jwt claims: " + err.Error()}
	}
	err = c.ValidateWithLeeway(jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{clientID}, Time: time.Unix(now, 0)},
		time.Duration(skew)*time.Second)
	if err != nil {
		return verdict{err: "jwt: " + err.Error()}
	}
	var payload json.RawMessage
	_ = tok.Claims(&payload)
	return verdict{ok: true, sub: tok.Subject, exp: tok.Expiry.Unix(), iat: tok.IssuedAt.Unix(), payload: string(payload)}
}

// sameClaims reports whether two accepted verdicts read the same token: payload, subject, expiry and issue time.
// The broker does not require sub; an absent sub reads as "" on every side.
func sameClaims(a, b verdict) bool {
	return compactJSON(a.payload) == compactJSON(b.payload) && a.sub == b.sub && a.exp == b.exp && a.iat == b.iat
}

// compactJSON removes insignificant whitespace (go-oidc hands out the payload without trailing whitespace).
func compactJSON(s string) string {
	var b bytes.Buffer
	if json.Compact(&b, []byte(s)) != nil {
		return "invalid: " + s
	}
	return b.String()
}

// claims returns the default payload of a valid token with overrides (a nil value removes the claim).
func claims(over map[string]any) string {
	m := map[string]any{"iss": issuer, "sub": "user-1", "aud": clientID, "exp": now + 300, "iat": now - 10,
		"nonce": nonce}
	for k, v := range over {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return mustJSON(m)
}

// hdr returns a header with alg and kid (omitted if empty) and extra members.
func hdr(alg, kid string, extra map[string]any) string {
	m := map[string]any{"alg": alg}
	if kid != "" {
		m["kid"] = kid
	}
	for k, v := range extra {
		m[k] = v
	}
	return mustJSON(m)
}
