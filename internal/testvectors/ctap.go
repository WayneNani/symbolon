package testvectors

import (
	"strconv"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Fixed P-256 scalars of the CTAP vectors (both below the group order).
var (
	platformScalar      = seq(0x11, 32)
	authenticatorScalar = seq(0x41, 32)
)

// genCTAP writes ctap.json: the PIN/UV auth protocols 1 and 2 of CTAP 2.1 (§6.5.6, §6.5.7) and the hmac-secret
// round trip (§12.5), as native clients use them with a security key (05 SK-6, SK-8).
func genCTAP() (*File, error) {
	f := &File{Construction: "ctap", Spec: "05 SK-6, SK-8; CTAP 2.1 §6.5.6, §6.5.7, §12.5",
		Notes: "op shared: Z = x-coordinate of ECDH(P-256) between platform_scalar and (peer_x, peer_y); protocol 1: " +
			"shared = SHA-256(Z); protocol 2: shared = HKDF-SHA-256(Z, salt = 32 zero bytes, \"CTAP2 HMAC key\", 32) || " +
			"HKDF-SHA-256(Z, salt = 32 zero bytes, \"CTAP2 AES key\", 32). op encrypt/decrypt: AES-256-CBC without padding; " +
			"protocol 1 under shared with a zero IV, protocol 2 under shared[32:64] with the IV prepended to the " +
			"ciphertext. op authenticate: protocol 1 LEFT(HMAC-SHA-256(key, msg), 16), protocol 2 HMAC-SHA-256(key[0:32], " +
			"msg). op hmac-secret: salt_enc = encrypt(shared, salt), salt_auth = authenticate(shared, salt_enc), output = " +
			"HMAC-SHA-256(cred_random, salt), output_enc = encrypt(shared, output). pin_hash = LEFT(SHA-256(pin), 16)."}
	p, err := crypto.CTAPKeyFromScalar(platformScalar)
	if err != nil {
		return nil, err
	}
	a, err := crypto.CTAPKeyFromScalar(authenticatorScalar)
	if err != nil {
		return nil, err
	}
	px, py := p.Public()
	ax, ay := a.Public()
	pinHash := crypto.Hash([]byte("1234"))
	token := seq(0x60, 32)
	cdh := crypto.Hash([]byte(`{"type":"webauthn.get"}`))
	credRandom := seq(0x70, 32)
	salt := crypto.PRFSalt(append(append(crypto.Label("prf"), accountID...), authorityID...))
	shared := map[int]crypto.Secret{}
	for _, proto := range []int{crypto.CTAPProtocol1, crypto.CTAPProtocol2} {
		ps := strconv.Itoa(proto)
		s, err := p.Shared(proto, ax, ay)
		if err != nil {
			return nil, err
		}
		shared[proto] = s
		f.Vectors = append(f.Vectors, Vector{Name: "protocol " + ps + ": key agreement",
			Input: map[string]string{"op": "shared", "protocol": ps, "platform_scalar": h(platformScalar),
				"peer_x": h(ax), "peer_y": h(ay)},
			Output: map[string]string{"platform_x": h(px), "platform_y": h(py), "shared": h(s)}, Valid: true})
		enc, err := crypto.CTAPEncrypt(proto, s, pinHash[:16])
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, Vector{Name: "protocol " + ps + ": pinHashEnc",
			Input:  map[string]string{"op": "encrypt", "protocol": ps, "key": h(s), "pt": h(pinHash[:16]), "pin": "1234"},
			Output: map[string]string{"ct": h(enc)}, Valid: true})
		tokenEnc, err := crypto.CTAPEncrypt(proto, s, token)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, Vector{Name: "protocol " + ps + ": pinUvAuthToken from the authenticator",
			Input:  map[string]string{"op": "decrypt", "protocol": ps, "key": h(s), "ct": h(tokenEnc)},
			Output: map[string]string{"pt": h(token)}, Valid: true})
		tag, err := crypto.CTAPAuthenticate(proto, token, cdh[:])
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, Vector{Name: "protocol " + ps + ": pinUvAuthParam over clientDataHash",
			Input:  map[string]string{"op": "authenticate", "protocol": ps, "key": h(token), "msg": h(cdh[:])},
			Output: map[string]string{"tag": h(tag)}, Valid: true})
		v, err := hmacSecretVector(proto, s, credRandom, salt[:])
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	neg, err := ctapNegatives(p, shared, token, cdh[:])
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, neg...)
	return f, nil
}

// hmacSecretVector is the hmac-secret round trip of one protocol (05 SK-8).
func hmacSecretVector(proto int, shared crypto.Secret, credRandom, salt []byte) (Vector, error) {
	ps := strconv.Itoa(proto)
	saltEnc, err := crypto.CTAPEncrypt(proto, shared, salt)
	if err != nil {
		return Vector{}, err
	}
	saltAuth, err := crypto.CTAPAuthenticate(proto, shared, saltEnc)
	if err != nil {
		return Vector{}, err
	}
	out, err := crypto.CTAPHMACSecret(credRandom, salt)
	if err != nil {
		return Vector{}, err
	}
	outEnc, err := crypto.CTAPEncrypt(proto, shared, out)
	if err != nil {
		return Vector{}, err
	}
	return Vector{Name: "protocol " + ps + ": hmac-secret round trip",
		Input: map[string]string{"op": "hmac-secret", "protocol": ps, "shared": h(shared), "cred_random": h(credRandom),
			"salt": h(salt)},
		Output: map[string]string{"salt_enc": h(saltEnc), "salt_auth": h(saltAuth), "output": h(out),
			"output_enc": h(outEnc)}, Valid: true}, nil
}

// ctapNegatives are the one-rule-violated cases of ctap.json.
func ctapNegatives(p *crypto.CTAPKey, shared map[int]crypto.Secret, token, msg []byte) ([]Vector, error) {
	var out []Vector
	add := func(name string, in map[string]string, err error) error {
		v, err := negative(name, in, err)
		if err != nil {
			return err
		}
		out = append(out, v)
		return nil
	}
	tag1, _ := crypto.CTAPAuthenticate(crypto.CTAPProtocol1, token, msg)
	tag2, _ := crypto.CTAPAuthenticate(crypto.CTAPProtocol2, token, msg)
	offX, offY := seq(0x01, 32), seq(0x02, 32)
	_, errOff := p.Shared(crypto.CTAPProtocol2, offX, offY)
	_, errOdd := crypto.CTAPDecrypt(crypto.CTAPProtocol2, shared[crypto.CTAPProtocol2], seq(0x05, 40))
	_, errProto := crypto.CTAPAuthenticate(3, token, msg)
	cases := []struct {
		name string
		in   map[string]string
		err  error
	}{
		{"ctap: modified tag", map[string]string{"op": "verify", "protocol": "2", "key": h(token), "msg": h(msg),
			"tag": h(flip(tag2, 0))}, crypto.CTAPVerify(crypto.CTAPProtocol2, token, msg, flip(tag2, 0))},
		{"ctap: tag of the other protocol", map[string]string{"op": "verify", "protocol": "1", "key": h(token),
			"msg": h(msg), "tag": h(tag2)}, crypto.CTAPVerify(crypto.CTAPProtocol1, token, msg, tag2)},
		{"ctap: truncated tag", map[string]string{"op": "verify", "protocol": "1", "key": h(token), "msg": h(msg),
			"tag": h(tag1[:15])}, crypto.CTAPVerify(crypto.CTAPProtocol1, token, msg, tag1[:15])},
		{"ctap: peer point off the curve", map[string]string{"op": "shared", "protocol": "2",
			"platform_scalar": h(platformScalar), "peer_x": h(offX), "peer_y": h(offY)}, errOff},
		{"ctap: ciphertext not a multiple of the block size", map[string]string{"op": "decrypt", "protocol": "2",
			"key": h(shared[crypto.CTAPProtocol2]), "ct": h(seq(0x05, 40))}, errOdd},
		{"ctap: unknown protocol", map[string]string{"op": "authenticate", "protocol": "3", "key": h(token),
			"msg": h(msg)}, errProto},
	}
	for _, c := range cases {
		if err := add(c.name, c.in, c.err); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// genPRF writes prf.json: the PRF input, the hmac-secret salt, the derived authority and its binding tag of a
// passkey authority (02 §3.2, §3.4, PK-2), and the security-key unlock of the desktop app (07 KS-9).
func genPRF() (*File, error) {
	f := &File{Construction: "prf", Spec: "02 §3.2, §3.4, PK-2; 07 KS-9",
		Notes: "op passkey: prf_input = LABEL(\"prf\") || account || authority; salt = SHA-256(\"WebAuthn PRF\" || 0x00 || " +
			"prf_input); seed = HKDF(prf_out, authority, LABEL(\"authority-seed\"), 160) and kid of its bundle; K_bind = " +
			"HKDF(prf_out, authority, LABEL(\"authority-bind\"), 32); bind = MAC(K_bind, \"authority-bind\", {account, " +
			"genesis, authority, kind: \"passkey\", at: {seq: at_seq, hash: at_hash}}), at the position the " +
			"add-authority entry extends (its seq - 1 and prev). op unlock: unlock_input = LABEL(\"unlock\") || authority (the device " +
			"authority); salt as above; K_unlock = HKDF(prf_out, authority, LABEL(\"security-key-unlock\"), 32); wrap = " +
			"Wrap(K_unlock, \"platform-secret\", {authority, credential: H(credential_id)}, platform_secret)."}
	prfOut := seq(0x30, 32)
	genesis := seq(0x50, 32)
	atSeq, atHash := uint64(3), seq(0x58, 32) // the add-authority entry has seq 4 and prev atHash
	input := append(append(crypto.Label("prf"), accountID...), authorityID...)
	salt := crypto.PRFSalt(input)
	keys, err := crypto.DeriveAuthorityKeys(prfOut, authorityID)
	if err != nil {
		return nil, err
	}
	kb, err := crypto.HKDF(prfOut, authorityID, crypto.Label("authority-bind"), 32)
	if err != nil {
		return nil, err
	}
	bindMsg := func(account, gen []byte, s uint64, ah []byte) []byte {
		return mustCBOR(map[string]any{"account": account, "genesis": gen, "authority": authorityID, "kind": "passkey",
			"at": map[string]any{"seq": s, "hash": ah}})
	}
	bind, err := crypto.MAC(kb, "authority-bind", bindMsg(accountID, genesis, atSeq, atHash))
	if err != nil {
		return nil, err
	}
	kid := keys.Kid()
	f.Vectors = append(f.Vectors, Vector{Name: "passkey authority",
		Input: map[string]string{"op": "passkey", "account": h(accountID), "authority": h(authorityID),
			"prf_out": h(prfOut), "genesis": h(genesis), "at_seq": strconv.FormatUint(atSeq, 10), "at_hash": h(atHash)},
		Output: map[string]string{"prf_input": h(input), "salt": h(salt[:]), "seed": h(keys.Seed()), "kid": h(kid[:]),
			"k_bind": h(kb), "bind": h(bind)}, Valid: true})

	device := seq(0xb8, 16)
	credential := seq(0x90, 48)
	platform := seq(0x20, 32)
	unlockOut := seq(0x38, 32)
	uInput := append(crypto.Label("unlock"), device...)
	uSalt := crypto.PRFSalt(uInput)
	ku, err := crypto.HKDF(unlockOut, device, crypto.Label("security-key-unlock"), 32)
	if err != nil {
		return nil, err
	}
	ad := func(cred []byte) []byte {
		ch := crypto.Hash(cred)
		return mustCBOR(map[string]any{"authority": device, "credential": ch[:]})
	}
	wrap, err := crypto.Wrap(ku, "platform-secret", ad(credential), platform)
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, Vector{Name: "security-key unlock",
		Input: map[string]string{"op": "unlock", "authority": h(device), "credential": h(credential),
			"prf_out": h(unlockOut), "platform_secret": h(platform)},
		Output: map[string]string{"unlock_input": h(uInput), "salt": h(uSalt[:]), "k_unlock": h(ku), "wrap": h(wrap)},
		Valid:  true})

	for _, n := range []struct {
		name        string
		account, gn []byte
		atSeq       uint64
		atHash      []byte
	}{
		{"bind: wrong account", seq(0xa1, 16), genesis, atSeq, atHash},
		{"bind: wrong genesis", accountID, seq(0x51, 32), atSeq, atHash},
		{"bind: other history (another prev at the same seq)", accountID, genesis, atSeq, seq(0x59, 32)},
	} {
		v, err := negative(n.name, map[string]string{"op": "bind", "account": h(n.account), "genesis": h(n.gn),
			"at_seq": strconv.FormatUint(n.atSeq, 10), "at_hash": h(n.atHash), "authority": h(authorityID), "prf_out": h(prfOut),
			"bind": h(bind)},
			crypto.VerifyMAC(kb, "authority-bind", bindMsg(n.account, n.gn, n.atSeq, n.atHash), bind))
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	other := seq(0x91, 48)
	_, err = crypto.Unwrap(ku, "platform-secret", ad(other), wrap)
	v, err := negative("unlock: wrap under another credential", map[string]string{"op": "unwrap",
		"authority": h(device), "credential": h(other), "prf_out": h(unlockOut), "wrap": h(wrap)}, err)
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, v)
	return f, nil
}
