package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"testing"
)

// TestVectorsCTAP checks spec/test-vectors/ctap.json (05 SK-8): key agreement, encrypt, decrypt, authenticate and
// the hmac-secret round trip of both PIN/UV auth protocols, with the IV of protocol 2 taken from the vector.
func TestVectorsCTAP(t *testing.T) {
	runVectors(t, "ctap.json", func(t *testing.T, in, out map[string]string) error {
		proto, err := strconv.Atoi(in["protocol"])
		if err != nil {
			t.Fatal(err)
		}
		switch in["op"] {
		case "shared":
			return vectorShared(t, proto, in, out)
		case "encrypt":
			key, pt, ct := unhex(t, in["key"]), unhex(t, in["pt"]), unhex(t, out["ct"])
			got, err := ctapEncrypt(proto, key, pt, ivOf(proto, ct))
			if err != nil {
				return err
			}
			eqHex(t, "ct", got, out["ct"])
			back, err := CTAPDecrypt(proto, key, got)
			if err != nil {
				return err
			}
			eqHex(t, "pt", back, in["pt"])
			return nil
		case "decrypt":
			pt, err := CTAPDecrypt(proto, unhex(t, in["key"]), unhex(t, in["ct"]))
			if err != nil {
				return err
			}
			eqHex(t, "pt", pt, out["pt"])
			return nil
		case "authenticate":
			tag, err := CTAPAuthenticate(proto, unhex(t, in["key"]), unhex(t, in["msg"]))
			if err != nil {
				return err
			}
			eqHex(t, "tag", tag, out["tag"])
			return CTAPVerify(proto, unhex(t, in["key"]), unhex(t, in["msg"]), tag)
		case "verify":
			return CTAPVerify(proto, unhex(t, in["key"]), unhex(t, in["msg"]), unhex(t, in["tag"]))
		case "hmac-secret":
			return vectorHMACSecret(t, proto, in, out)
		}
		t.Fatalf("unknown op %q", in["op"])
		return nil
	})
}

func ivOf(proto int, ct []byte) []byte {
	if proto == CTAPProtocol2 {
		return ct[:aesBlock]
	}
	return nil
}

func vectorShared(t *testing.T, proto int, in, out map[string]string) error {
	p, err := CTAPKeyFromScalar(unhex(t, in["platform_scalar"]))
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.Shared(proto, unhex(t, in["peer_x"]), unhex(t, in["peer_y"]))
	if err != nil {
		return err
	}
	x, y := p.Public()
	eqHex(t, "platform_x", x, out["platform_x"])
	eqHex(t, "platform_y", y, out["platform_y"])
	eqHex(t, "shared", s, out["shared"])
	return nil
}

// vectorHMACSecret replays both sides: the platform encrypts and authenticates the salt, the authenticator checks
// saltAuth, decrypts, computes the output and encrypts it, the platform decrypts it.
func vectorHMACSecret(t *testing.T, proto int, in, out map[string]string) error {
	shared, salt := unhex(t, in["shared"]), unhex(t, in["salt"])
	saltEnc := unhex(t, out["salt_enc"])
	got, err := ctapEncrypt(proto, shared, salt, ivOf(proto, saltEnc))
	if err != nil {
		return err
	}
	eqHex(t, "salt_enc", got, out["salt_enc"])
	auth, err := CTAPAuthenticate(proto, shared, saltEnc)
	if err != nil {
		return err
	}
	eqHex(t, "salt_auth", auth, out["salt_auth"])
	if err := CTAPVerify(proto, shared, saltEnc, unhex(t, out["salt_auth"])); err != nil {
		return err
	}
	dec, err := CTAPDecrypt(proto, shared, saltEnc)
	if err != nil {
		return err
	}
	o, err := CTAPHMACSecret(unhex(t, in["cred_random"]), dec)
	if err != nil {
		return err
	}
	eqHex(t, "output", o, out["output"])
	outEnc := unhex(t, out["output_enc"])
	enc, err := ctapEncrypt(proto, shared, o, ivOf(proto, outEnc))
	if err != nil {
		return err
	}
	eqHex(t, "output_enc", enc, out["output_enc"])
	back, err := CTAPDecrypt(proto, shared, outEnc)
	if err != nil {
		return err
	}
	eqHex(t, "decrypted output", back, out["output"])
	return nil
}

func TestPRFSalt(t *testing.T) {
	// WebAuthn L3 §10.1.4: salt = SHA-256(UTF8Encode("WebAuthn PRF") || 0x00 || input).
	got := PRFSalt([]byte("x"))
	want := Hash([]byte("WebAuthn PRF\x00x"))
	if got != want {
		t.Fatal("salt mismatch")
	}
	if PRFSalt(nil) == got {
		t.Fatal("salt ignores the input")
	}
}

func TestCTAPKeyAgreement(t *testing.T) {
	a, b := GenerateCTAPKey(), GenerateCTAPKey()
	ax, ay := a.Public()
	bx, by := b.Public()
	if len(ax) != CTAPCoordSize || len(ay) != CTAPCoordSize {
		t.Fatal("coordinate size")
	}
	for _, proto := range []int{CTAPProtocol1, CTAPProtocol2} {
		s1, err := a.Shared(proto, bx, by)
		if err != nil {
			t.Fatal(err)
		}
		s2, err := b.Shared(proto, ax, ay)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(s1, s2) {
			t.Fatalf("protocol %d: shared secrets differ", proto)
		}
		if len(s1) != KeySize*proto {
			t.Fatalf("protocol %d: shared secret of %d bytes", proto, len(s1))
		}
	}
	for _, c := range []struct {
		name  string
		proto int
		x, y  []byte
		want  error
	}{
		{"unknown protocol", 0, bx, by, ErrCTAPProtocol},
		{"short x", CTAPProtocol1, bx[:31], by, ErrPublicKey},
		{"short y", CTAPProtocol1, bx, by[:31], ErrPublicKey},
		{"off the curve", CTAPProtocol2, bx, bytes.Repeat([]byte{1}, 32), ErrPublicKey},
		// The same 64 bytes split 31 + 33: a valid point if only the total length were checked.
		{"x one byte short, y one long", CTAPProtocol1, bx[:31], append([]byte{bx[31]}, by...), ErrPublicKey},
	} {
		if _, err := a.Shared(c.proto, c.x, c.y); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	for _, bad := range [][]byte{make([]byte, 32), bytes.Repeat([]byte{0xff}, 32), make([]byte, 31)} {
		if _, err := CTAPKeyFromScalar(bad); !errors.Is(err, ErrKeySize) {
			t.Errorf("scalar %x: %v", bad, err)
		}
	}
	if s := fmt.Sprintf("%v %s %#v %x", a, a, a, a); s != "[REDACTED] [REDACTED] [REDACTED] [REDACTED]" {
		t.Fatalf("key printed: %s", s)
	}
	if a.String() != Redacted || a.GoString() != Redacted {
		t.Fatal("String or GoString not redacted")
	}
}

func TestCTAPEncryptDecrypt(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 64)
	pt := bytes.Repeat([]byte{9}, 32)
	for _, c := range []struct {
		proto int
		key   []byte
		size  int
	}{{CTAPProtocol1, k1, 32}, {CTAPProtocol2, k2, 48}} {
		ct, err := CTAPEncrypt(c.proto, c.key, pt)
		if err != nil {
			t.Fatal(err)
		}
		if len(ct) != c.size {
			t.Fatalf("protocol %d: %d bytes", c.proto, len(ct))
		}
		back, err := CTAPDecrypt(c.proto, c.key, ct)
		if err != nil || !bytes.Equal(back, pt) {
			t.Fatalf("protocol %d: round trip %x %v", c.proto, back, err)
		}
	}
	if a, b := must(CTAPEncrypt(CTAPProtocol2, k2, pt)), must(CTAPEncrypt(CTAPProtocol2, k2, pt)); bytes.Equal(a, b) {
		t.Fatal("protocol 2 reused the IV")
	}
	if a, b := must(CTAPEncrypt(CTAPProtocol1, k1, pt)), must(CTAPEncrypt(CTAPProtocol1, k1, pt)); !bytes.Equal(a, b) {
		t.Fatal("protocol 1 is not deterministic")
	}
	for _, c := range []struct {
		name  string
		proto int
		key   []byte
		pt    []byte
		want  error
	}{
		{"unknown protocol", 3, k1, pt, ErrCTAPProtocol},
		{"protocol 1 with a 64-byte key", CTAPProtocol1, k2, pt, ErrKeySize},
		{"protocol 2 with a 32-byte key", CTAPProtocol2, k1, pt, ErrKeySize},
		{"protocol 2 with a 16-byte key", CTAPProtocol2, k1[:16], pt, ErrKeySize},
		{"protocol 1 with a 16-byte key", CTAPProtocol1, k1[:16], pt, ErrKeySize},
		{"protocol 1 empty", CTAPProtocol1, k1, nil, ErrMalformed},
		{"protocol 2 empty", CTAPProtocol2, k2, nil, ErrMalformed},
		{"protocol 1 not a block multiple", CTAPProtocol1, k1, pt[:17], ErrMalformed},
		{"protocol 2 not a block multiple", CTAPProtocol2, k2, pt[:17], ErrMalformed},
	} {
		if _, err := CTAPEncrypt(c.proto, c.key, c.pt); !errors.Is(err, c.want) {
			t.Errorf("encrypt %s: %v, want %v", c.name, err, c.want)
		}
	}
	for _, c := range []struct {
		name  string
		proto int
		key   []byte
		ct    []byte
		want  error
	}{
		{"unknown protocol", 0, k1, pt, ErrCTAPProtocol},
		{"protocol 1 with a 64-byte key", CTAPProtocol1, k2, pt, ErrKeySize},
		{"protocol 2 with a 32-byte key", CTAPProtocol2, k1, pt, ErrKeySize},
		{"protocol 2 with a 16-byte key", CTAPProtocol2, k1[:16], pt, ErrKeySize},
		{"protocol 1 with a 16-byte key", CTAPProtocol1, k1[:16], pt, ErrKeySize},
		{"protocol 1 empty", CTAPProtocol1, k1, nil, ErrMalformed},
		{"protocol 2 shorter than the IV", CTAPProtocol2, k2, pt[:15], ErrMalformed},
		{"protocol 2 only the IV", CTAPProtocol2, k2, pt[:16], ErrMalformed},
		{"protocol 1 not a block multiple", CTAPProtocol1, k1, pt[:17], ErrMalformed},
		{"protocol 2 not a block multiple", CTAPProtocol2, k2, pt[:31], ErrMalformed},
	} {
		if _, err := CTAPDecrypt(c.proto, c.key, c.ct); !errors.Is(err, c.want) {
			t.Errorf("decrypt %s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestCTAPAuthenticate(t *testing.T) {
	msg := []byte("clientDataHash")
	k16, k32, k64 := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{2}, 64)
	for _, c := range []struct {
		proto int
		key   []byte
		size  int
	}{{CTAPProtocol1, k16, 16}, {CTAPProtocol1, k32, 16}, {CTAPProtocol2, k32, 32}, {CTAPProtocol2, k64, 32}} {
		tag, err := CTAPAuthenticate(c.proto, c.key, msg)
		if err != nil || len(tag) != c.size {
			t.Fatalf("protocol %d key %d: %d bytes, %v", c.proto, len(c.key), len(tag), err)
		}
		if err := CTAPVerify(c.proto, c.key, msg, tag); err != nil {
			t.Fatal(err)
		}
	}
	// Protocol 2 uses only the HMAC half of a 64-byte shared secret.
	if !bytes.Equal(must(CTAPAuthenticate(CTAPProtocol2, k64, msg)), must(CTAPAuthenticate(CTAPProtocol2, k32, msg))) {
		t.Fatal("protocol 2 did not use the first 32 bytes")
	}
	for _, c := range []struct {
		name  string
		proto int
		key   []byte
		want  error
	}{
		{"unknown protocol", 4, k32, ErrCTAPProtocol},
		{"protocol 1 with a 64-byte key", CTAPProtocol1, k64, ErrKeySize},
		{"protocol 1 with a 15-byte key", CTAPProtocol1, k16[:15], ErrKeySize},
		{"protocol 2 with a 31-byte key", CTAPProtocol2, k32[:31], ErrKeySize},
	} {
		if _, err := CTAPAuthenticate(c.proto, c.key, msg); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if err := CTAPVerify(c.proto, c.key, msg, nil); !errors.Is(err, c.want) {
			t.Errorf("verify %s: %v, want %v", c.name, err, c.want)
		}
	}
	tag := must(CTAPAuthenticate(CTAPProtocol2, k32, msg))
	if err := CTAPVerify(CTAPProtocol2, k32, []byte("other"), tag); !errors.Is(err, ErrAuth) {
		t.Fatalf("other message: %v", err)
	}
}

func TestCTAPHMACSecret(t *testing.T) {
	cr, salt := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	out, err := CTAPHMACSecret(cr, salt)
	if err != nil || len(out) != 32 {
		t.Fatalf("%d %v", len(out), err)
	}
	if bytes.Equal(out, must(CTAPHMACSecret(cr, bytes.Repeat([]byte{5}, 32)))) {
		t.Fatal("output ignores the salt")
	}
	if _, err := CTAPHMACSecret(cr[:31], salt); !errors.Is(err, ErrKeySize) {
		t.Fatalf("short credRandom: %v", err)
	}
	if _, err := CTAPHMACSecret(cr, salt[:31]); !errors.Is(err, ErrLength) {
		t.Fatalf("short salt: %v", err)
	}
	if _, err := CTAPHMACSecret(cr, append(salt, 0)); !errors.Is(err, ErrLength) {
		t.Fatalf("long salt: %v", err)
	}
}

// FuzzCTAPDecrypt feeds authenticator-supplied ciphertexts (pinUvAuthToken, hmac-secret output) to the decryption of
// both protocols: it never panics and returns a block multiple or an error.
func FuzzCTAPDecrypt(f *testing.F) {
	f.Add(uint8(1), make([]byte, 32))
	f.Add(uint8(2), make([]byte, 48))
	f.Add(uint8(2), make([]byte, 15))
	f.Fuzz(func(t *testing.T, proto uint8, ct []byte) {
		p, key := int(proto%2)+1, bytes.Repeat([]byte{7}, 64)
		if p == CTAPProtocol1 {
			key = key[:32]
		}
		pt, err := CTAPDecrypt(p, key, ct)
		if err == nil && len(pt)%aesBlock != 0 {
			t.Fatalf("plaintext of %d bytes", len(pt))
		}
	})
}
