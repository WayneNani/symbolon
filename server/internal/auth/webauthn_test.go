package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	fx "github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/rpid"
)

// softKey is a minimal software WebAuthn authenticator (ES256, attestation "none", RP ID rp, origin https://rp).
// The API tests have the same helper; it is repeated here because coverage is measured for each package on its own.
type softKey struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	credID []byte
	count  uint32
	rp     string
}

func newSoftKey(t *testing.T) *softKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &softKey{t: t, key: key, credID: id, rp: DefaultRPID}
}

func (a *softKey) clientData(typ string, optionsJSON []byte) []byte {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		a.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": o.PublicKey.Challenge, "origin": "https://" + a.rp})
	return b
}

func (a *softKey) authData(attested bool) []byte {
	rp := sha256.Sum256([]byte(a.rp))
	flags := byte(0x01 | 0x04) // user present, user verified
	if attested {
		flags |= 0x40
	}
	out := binary.BigEndian.AppendUint32(append(rp[:], flags), a.count)
	if attested {
		pub, err := a.key.PublicKey.Bytes() // 0x04 || X || Y
		if err != nil {
			a.t.Fatal(err)
		}
		cose, err := fx.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
		if err != nil {
			a.t.Fatal(err)
		}
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.credID)))
		out = append(append(out, a.credID...), cose...)
	}
	return out
}

func (a *softKey) attest(optionsJSON []byte) []byte {
	obj, err := fx.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(true)})
	if err != nil {
		a.t.Fatal(err)
	}
	return a.response(map[string]any{"clientDataJSON": b64(a.clientData("webauthn.create", optionsJSON)),
		"attestationObject": b64(obj)})
}

// assert answers request options with the given sign counter.
func (a *softKey) assert(optionsJSON, userHandle []byte, count uint32) []byte {
	a.count = count
	cd := a.clientData("webauthn.get", optionsJSON)
	ad := a.authData(false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	return a.response(map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig),
		"userHandle": b64(userHandle)})
}

func (a *softKey) response(resp map[string]any) []byte {
	b, err := json.Marshal(map[string]any{"id": b64(a.credID), "rawId": b64(a.credID), "type": "public-key",
		"response": resp, "clientExtensionResults": map[string]any{}})
	if err != nil {
		a.t.Fatal(err)
	}
	return b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// TestWebAuthnCeremonies registers a passkey and signs in with it, then checks that every manipulation of the
// ceremonies fails: an attestation for another challenge, an assertion by another key, a sign counter that does
// not advance (possible clone) and a malformed user handle.
func TestWebAuthnCeremonies(t *testing.T) {
	w, err := NewWebAuthn(DefaultRPID, []string{DefaultOrigin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	account := make([]byte, 16)
	account[0] = 1
	key := newSoftKey(t)

	if _, _, _, err := w.BeginRegistration(nil, "alice", nil); err == nil {
		t.Error("registration without a user handle")
	}
	opts, session, challenge, err := w.BeginRegistration(account, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(challenge) < 16 {
		t.Fatalf("challenge of %d bytes", len(challenge))
	}
	otherOpts, _, _, err := w.BeginRegistration(account, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.FinishRegistration(account, "alice", session, key.attest(otherOpts)); !errors.Is(err, ErrWebAuthn) {
		t.Errorf("attestation for another challenge: %v", err)
	}
	if _, err := w.FinishRegistration(account, "alice", session, []byte(`{"clientExtensionResults":{}}`)); !errors.Is(err, ErrWebAuthn) {
		t.Errorf("unparsable attestation: %v", err)
	}
	cred, err := w.FinishRegistration(account, "alice", session, key.attest(opts))
	if err != nil {
		t.Fatal(err)
	}

	// The credential survives the storage round trip and is excluded from a second registration.
	stored, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := DecodeCredentials([][]byte{stored})
	if err != nil {
		t.Fatal(err)
	}
	again, _, _, err := w.BeginRegistration(account, "alice", creds)
	if err != nil {
		t.Fatal(err)
	}
	var excl struct {
		PublicKey struct {
			Exclude []struct{ ID string } `json:"excludeCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(again, &excl); err != nil || len(excl.PublicKey.Exclude) != 1 {
		t.Errorf("existing credential not excluded: %s", again)
	}

	login := func() (opts, session []byte) {
		t.Helper()
		opts, session, err := w.BeginLogin(account, creds, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		return opts, session
	}
	opts, session = login()
	used, err := w.FinishLogin(account, creds, session, key.assert(opts, account, 5))
	if err != nil {
		t.Fatalf("valid assertion: %v", err)
	}
	if used.Authenticator.SignCount != 5 {
		t.Errorf("sign count %d, want 5", used.Authenticator.SignCount)
	}
	creds = []webauthn.Credential{*used}

	for _, tc := range []struct {
		name      string
		assertion func(opts []byte) []byte
	}{
		{"counter did not advance", func(o []byte) []byte { return key.assert(o, account, 5) }},
		{"counter went backwards", func(o []byte) []byte { return key.assert(o, account, 4) }},
		{"other key", func(o []byte) []byte { return newSoftKey(t).assert(o, account, 9) }},
		{"other user handle", func(o []byte) []byte { return key.assert(o, []byte("someone else"), 9) }},
	} {
		opts, session := login()
		if _, err := w.FinishLogin(account, creds, session, tc.assertion(opts)); !errors.Is(err, ErrWebAuthn) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	opts, session = login()
	if _, err := w.FinishLogin(account, creds, session, key.assert(opts, account, 6)); err != nil {
		t.Errorf("advanced counter: %v", err)
	}
}

// TestProofWindowBoundaries: a proof exactly ProofMaxAge old or ProofMaxSkew ahead is accepted, one second
// beyond either edge is refused as ErrProofTime (SV-11), which still matches ErrProof.
func TestProofWindowBoundaries(t *testing.T) {
	key := crypto.GenerateSessionKey()
	raw := must(ParseToken(must2(NewToken())))
	now := time.Unix(1_800_000_000, 0)
	body := []byte("{}")
	for _, tc := range []struct {
		name   string
		offset time.Duration
		ok     bool
	}{
		{"oldest", -ProofMaxAge, true},
		{"too old", -ProofMaxAge - time.Second, false},
		{"newest", ProofMaxSkew, true},
		{"too new", ProofMaxSkew + time.Second, false},
	} {
		n := &nonces{seen: map[string]bool{}}
		nonce := make([]byte, nonceSize)
		_, _ = rand.Read(nonce)
		ts := uint64(now.Add(tc.offset).Unix())
		sig := must(key.Sign(LabelRequest, proofMessage("/p", TokenHash(raw), ts, nonce, body)))
		header := b64(must(cbor.Marshal(proofHeader{Time: ts, Nonce: nonce, Sig: sig})))
		err := VerifyRequest(key.Public(), header, "/p", TokenHash(raw), body, now, n.use)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok && (!errors.Is(err, ErrProofTime) || !errors.Is(err, ErrProof)) {
			t.Errorf("%s: %v, want the clock refusal", tc.name, err)
		}
	}
}

func must2(tok string, _ []byte) string { return tok }

// TestWebAuthnOwnRPID (02 §13, RI-5): a deployment with its own RP ID verifies ceremonies for that RP ID and its
// origin and refuses a key that answers for another RP ID; an invalid RP ID does not configure.
func TestWebAuthnOwnRPID(t *testing.T) {
	const own = "passkey.example.org"
	if _, err := NewWebAuthn("Passkey.example.org", nil, nil); !errors.Is(err, rpid.ErrInvalid) {
		t.Fatalf("invalid RP ID: %v", err)
	}
	w, err := NewWebAuthn(own, []string{"https://" + own}, nil)
	if err != nil {
		t.Fatal(err)
	}
	account := make([]byte, 16)
	account[0] = 2
	opts, session, _, err := w.BeginRegistration(account, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			RP struct{ ID string } `json:"rp"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &o); err != nil || o.PublicKey.RP.ID != own {
		t.Fatalf("options name %q (%v)", o.PublicKey.RP.ID, err)
	}
	other := newSoftKey(t) // answers for the default RP ID
	if _, err := w.FinishRegistration(account, "alice", session, other.attest(opts)); !errors.Is(err, ErrWebAuthn) {
		t.Fatalf("attestation for another RP ID: %v", err)
	}
	key := newSoftKey(t)
	key.rp = own
	opts, session, _, err = w.BeginRegistration(account, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := w.FinishRegistration(account, "alice", session, key.attest(opts))
	if err != nil {
		t.Fatal(err)
	}
	creds := []webauthn.Credential{*cred}
	opts, session, err = w.BeginLogin(account, creds, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.FinishLogin(account, creds, session, key.assert(opts, account, 1)); err != nil {
		t.Fatalf("assertion: %v", err)
	}
	opts, session, err = w.BeginLogin(account, creds, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	key.rp = DefaultRPID
	if _, err := w.FinishLogin(account, creds, session, key.assert(opts, account, 2)); !errors.Is(err, ErrWebAuthn) {
		t.Fatalf("assertion for another RP ID: %v", err)
	}
}
