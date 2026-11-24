package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"testing"
)

func b64u(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestWebPushRFC8291 seals the example of RFC 8291 Appendix A with its sender key and salt and opens it again.
func TestWebPushRFC8291(t *testing.T) {
	as, err := ecdh.P256().NewPrivateKey(b64u(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	ua, err := webPushPublic(b64u(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"))
	if err != nil {
		t.Fatal(err)
	}
	auth := b64u(t, "BTBZMqHH6r4Tts7J_aSIgg")
	pt := b64u(t, "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24")
	body := webPushSeal(as, b64u(t, "DGv6ra1nlYgDCS1FRnbzlw"), ua, auth, pt)
	want := append(b64u(t, "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"),
		b64u(t, "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ")...)
	if !bytes.Equal(body, want) {
		t.Fatalf("body\n got %x\nwant %x", body, want)
	}
	got, err := WebPushOpen(b64u(t, "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"), auth, body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("pt = %q", got)
	}
}

// webPushSub returns a fresh subscription: private key, p256dh and auth.
func webPushSub(t *testing.T) (priv, pub, auth []byte) {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes(), k.PublicKey().Bytes(), randomBytes(WebPushAuthSize)
}

func TestWebPushRoundTrip(t *testing.T) {
	priv, pub, auth := webPushSub(t)
	for _, n := range []int{0, 1, 21, WebPushMaxPlaintext} {
		pt := bytes.Repeat([]byte{0x5a}, n)
		body, err := WebPushSeal(pub, auth, pt)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) != WebPushHeaderSize+n+1+GCMTagSize {
			t.Fatalf("len %d for %d bytes", len(body), n)
		}
		if binary.BigEndian.Uint32(body[16:]) != WebPushRecordSize {
			t.Fatal("rs")
		}
		got, err := WebPushOpen(priv, auth, body)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("%d bytes: wrong plaintext", n)
		}
	}
	// Fresh sender key and salt per message.
	a, _ := WebPushSeal(pub, auth, []byte("x"))
	b, _ := WebPushSeal(pub, auth, []byte("x"))
	if bytes.Equal(a[:WebPushHeaderSize], b[:WebPushHeaderSize]) {
		t.Fatal("header repeated")
	}
}

func TestWebPushKeys(t *testing.T) {
	_, pub, auth := webPushSub(t)
	compressed := append([]byte{0x02 | pub[64]&1}, pub[1:33]...)
	offCurve := bytes.Clone(pub)
	offCurve[64] ^= 1
	cases := []struct {
		name      string
		pub, auth []byte
		want      error
	}{
		{"valid", pub, auth, nil},
		{"auth short", pub, auth[:15], ErrKeySize},
		{"auth long", pub, append(bytes.Clone(auth), 0), ErrKeySize},
		{"compressed point", compressed, auth, ErrPublicKey},
		{"point with a trailing byte", append(bytes.Clone(pub), 0), auth, ErrPublicKey},
		{"not on the curve", offCurve, auth, ErrPublicKey},
		{"empty", nil, auth, ErrPublicKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := WebPushCheckKeys(c.pub, c.auth); !errors.Is(err, c.want) {
				t.Fatalf("check: %v, want %v", err, c.want)
			}
			_, err := WebPushSeal(c.pub, c.auth, []byte("p"))
			if !errors.Is(err, c.want) {
				t.Fatalf("seal: %v, want %v", err, c.want)
			}
		})
	}
	if _, err := WebPushSeal(pub, auth, make([]byte, WebPushMaxPlaintext+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized: %v", err)
	}
}

// webPushRecord seals an arbitrary record (plaintext with its padding) for the subscription, to test the padding
// rules that WebPushSeal never violates.
func webPushRecord(t *testing.T, pub, auth, record []byte) []byte {
	t.Helper()
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ua, err := webPushPublic(pub)
	if err != nil {
		t.Fatal(err)
	}
	salt := randomBytes(webPushSaltSize)
	aead, nonce := webPushKeys(must(as.ECDH(ua)), auth, pub, as.PublicKey().Bytes(), salt)
	body := append(append(append([]byte{}, salt...), 0, 0, 0x10, 0, WebPushPublicKeySize), as.PublicKey().Bytes()...)
	return aead.Seal(body, nonce, record, nil)
}

func TestWebPushOpenRejects(t *testing.T) {
	priv, pub, auth := webPushSub(t)
	body, err := WebPushSeal(pub, auth, []byte("symbolon/v1/push-sync"))
	if err != nil {
		t.Fatal(err)
	}
	with := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(body)) }
	rs := func(n int) []byte {
		return with(func(b []byte) []byte { binary.BigEndian.PutUint32(b[16:], uint32(n)); return b }) //nolint:gosec // small
	}
	record := len(body) - WebPushHeaderSize
	zero := make([]byte, WebPushPrivateKeySize)
	cases := []struct {
		name             string
		priv, auth, body []byte
		want             error
	}{
		{"auth short", priv, auth[:15], body, ErrKeySize},
		{"private key short", priv[:31], auth, body, ErrKeySize},
		{"private key zero", zero, auth, body, ErrKeySize},
		{"too short for one record", priv, auth, body[:WebPushHeaderSize+GCMTagSize], ErrMalformed},
		{"idlen 64", priv, auth, with(func(b []byte) []byte { b[20] = 64; return b }), ErrMalformed},
		{"record larger than rs", priv, auth, rs(record - 1), ErrMalformed},
		{"sender key not on the curve", priv, auth, with(func(b []byte) []byte { b[WebPushHeaderSize-1] ^= 1; return b }), ErrPublicKey},
		{"sender key compressed", priv, auth, with(func(b []byte) []byte { b[21] = 0x02; return b }), ErrPublicKey},
		{"modified tag", priv, auth, with(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }), ErrAuth},
		{"modified salt", priv, auth, with(func(b []byte) []byte { b[0] ^= 1; return b }), ErrAuth},
		{"wrong auth", priv, append([]byte{auth[0] ^ 1}, auth[1:]...), body, ErrAuth},
		{"oversized", priv, auth, append(bytes.Clone(body), make([]byte, WebPushMaxBody-len(body)+1)...), ErrTooLarge},
		{"delimiter 0x01", priv, auth, webPushRecord(t, pub, auth, []byte("ab\x01")), ErrAuth},
		{"no delimiter, only zeros", priv, auth, webPushRecord(t, pub, auth, []byte{0, 0}), ErrAuth},
		{"empty record", priv, auth, webPushRecord(t, pub, auth, nil), ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := WebPushOpen(c.priv, c.auth, c.body); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// Boundaries that must still open: rs exactly the record, trailing zero padding, a body of exactly the maximum
	// size and a record of exactly the minimum size.
	for name, b := range map[string][]byte{
		"rs equal to the record": rs(record),
		"zero padding":           webPushRecord(t, pub, auth, []byte("ab\x02\x00\x00")),
		"maximum body":           mustSeal(t, pub, auth, make([]byte, WebPushMaxPlaintext)),
		"empty plaintext":        webPushRecord(t, pub, auth, []byte{webPushDelimiter}),
	} {
		if _, err := WebPushOpen(priv, auth, b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func mustSeal(t *testing.T, pub, auth, pt []byte) []byte {
	t.Helper()
	b, err := WebPushSeal(pub, auth, pt)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != WebPushMaxBody && len(pt) == WebPushMaxPlaintext {
		t.Fatalf("maximum body is %d bytes", len(b))
	}
	return b
}

func TestVectorsWebPush(t *testing.T) {
	runVectors(t, "webpush.json", func(t *testing.T, in, out map[string]string) error {
		priv, auth := unhex(t, in["ua_private"]), unhex(t, in["auth"])
		k, err := ecdh.P256().NewPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, "ua_public", k.PublicKey().Bytes(), in["ua_public"])
		pt, err := WebPushOpen(priv, auth, unhex(t, in["body"]))
		if err != nil {
			return err
		}
		eqHex(t, "pt", pt, out["pt"])
		return nil
	})
}

func FuzzWebPushOpen(f *testing.F) {
	k, _ := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{0x11}, 32))
	auth := bytes.Repeat([]byte{0xa0}, WebPushAuthSize)
	body, _ := WebPushSeal(k.PublicKey().Bytes(), auth, []byte("symbolon/v1/push-sync"))
	f.Add(body)
	f.Add(body[:WebPushHeaderSize])
	f.Fuzz(func(t *testing.T, b []byte) {
		pt, err := WebPushOpen(k.Bytes(), auth, b)
		if err == nil && len(pt) > WebPushMaxPlaintext {
			t.Fatal("plaintext larger than a record")
		}
	})
}
