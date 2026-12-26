package testvectors

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
)

// RFC 8291 Appendix A (base64url without padding).
const (
	rfc8291UAPrivate = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"
	rfc8291UAPublic  = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
	rfc8291Auth      = "BTBZMqHH6r4Tts7J_aSIgg"
	rfc8291Header    = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
	rfc8291Record    = "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"
	rfc8291Plain     = "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24"
)

func b64u(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// genWebPush: the RFC 8291 example, the ping of spec 17 NT-4 under fixed subscription keys, and negative cases.
func genWebPush() (*File, error) {
	f := &File{Construction: "webpush", Spec: "17 NT-4; RFC 8291, RFC 8188",
		Notes: "body = salt(16) || rs(4, big-endian) || idlen(1) = 65 || as_public(65) || AES-128-GCM(CEK, NONCE, pt || 0x02). " +
			"IKM = HKDF(salt = auth, ikm = ECDH(ua, as), info = \"WebPush: info\" || 0x00 || ua_public || as_public, 32); " +
			"CEK = HKDF(salt, IKM, \"Content-Encoding: aes128gcm\" || 0x00, 16); NONCE = HKDF(salt, IKM, \"Content-Encoding: nonce\" || 0x00, 12). " +
			"The ping plaintext is LABEL(\"push-sync\") || slot (1113 zero bytes: no agent request); open with ua_private and auth."}
	rfcBody := append(b64u(rfc8291Header), b64u(rfc8291Record)...)
	f.Vectors = append(f.Vectors, Vector{Name: "RFC 8291 Appendix A",
		Input: map[string]string{"ua_private": h(b64u(rfc8291UAPrivate)), "ua_public": h(b64u(rfc8291UAPublic)),
			"auth": h(b64u(rfc8291Auth)), "body": h(rfcBody)},
		Output: map[string]string{"pt": h(b64u(rfc8291Plain))}, Valid: true})

	uaPriv := seq(0x11, crypto.WebPushPrivateKeySize)
	ua, err := ecdh.P256().NewPrivateKey(uaPriv)
	if err != nil {
		return nil, err
	}
	auth := seq(0xa0, crypto.WebPushAuthSize)
	ping := append(crypto.Label("push-sync"), make([]byte, agent.HintSlot)...)
	body, err := crypto.WebPushSeal(ua.PublicKey().Bytes(), auth, ping)
	if err != nil {
		return nil, err
	}
	in := func(auth, body []byte) map[string]string {
		return map[string]string{"ua_private": h(uaPriv), "ua_public": h(ua.PublicKey().Bytes()), "auth": h(auth),
			"body": h(body)}
	}
	f.Vectors = append(f.Vectors, Vector{Name: "ping", Input: in(auth, body), Output: map[string]string{"pt": h(ping)},
		Valid: true})

	shortIdlen := flip(body, 20) // idlen 65 → 64
	smallRS := append([]byte(nil), body...)
	binary.BigEndian.PutUint32(smallRS[16:], uint32(len(body)-crypto.WebPushHeaderSize-1)) //nolint:gosec // G115: < 4096
	offCurve := append([]byte(nil), body...)
	offCurve[crypto.WebPushHeaderSize-1] ^= 0x01 // last byte of the sender key's Y
	neg := []struct {
		name       string
		auth, body []byte
	}{
		{"webpush: modified tag", auth, flip(body, -1)},
		{"webpush: modified salt", auth, flip(body, 0)},
		{"webpush: wrong auth secret", flip(auth, 0), body},
		{"webpush: idlen other than 65", auth, shortIdlen},
		{"webpush: record larger than rs", auth, smallRS},
		{"webpush: truncated below one record", auth, body[:crypto.WebPushHeaderSize+16]},
		{"webpush: sender key not on the curve", auth, offCurve},
	}
	for _, n := range neg {
		_, err := crypto.WebPushOpen(uaPriv, n.auth, n.body)
		v, err := negative(n.name, in(n.auth, n.body), err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}
