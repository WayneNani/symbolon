package testvectors

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/sharelink"
)

// shareMetaAD is a share meta (08 §4) used as AD in caead-gcm.json.
func shareMetaAD(id []byte) []byte {
	return mustCBOR(map[string]any{"v": uint64(1), "id": id, "password": false, "created": uint64(1_800_000_000),
		"expires": uint64(1_800_604_800), "max_views": uint64(1)})
}

func genCAEADGCM() (*File, error) {
	f := &File{Construction: "caead-gcm", Spec: "01 §4 (A13); share meta 08 §4",
		Notes: "sealed = g(1) || nonce(12) || commitment(32) || ct || tag(16); g is the generation byte 0x01 (01 §1.1), " +
			"which the page refuses unless it is 0x01; the derivation of C and Ke is that of caead.json " +
			"(HKDF with the nonce as salt); AES-256-GCM with H(ad) as additional data; ad is used exactly as given"}
	key := seq(0x00, crypto.KeySize)
	id := seq(0x10, 16)
	pos := []struct {
		name, label string
		ad, pt      []byte
	}{
		{"share content", "share", shareMetaAD(id), bytes.Repeat([]byte{0x5a}, 256)},
		{"empty plaintext", "share", shareMetaAD(id), []byte{}},
		{"request meta (phase 3 label)", "request-meta", mustCBOR(map[string]any{"id": id}), []byte("purpose")},
	}
	var basic []byte
	for _, p := range pos {
		sealed, err := crypto.CAEADGCMSeal(key, p.label, p.ad, p.pt)
		if err != nil {
			return nil, err
		}
		if basic == nil {
			basic = sealed
		}
		f.Vectors = append(f.Vectors, Vector{
			Name: p.name,
			Input: map[string]string{"key": h(key), "label": p.label, "ad": h(p.ad),
				"nonce": h(sealed[g : g+crypto.GCMNonceSize]), "pt": h(p.pt)},
			Output: map[string]string{
				"commitment": h(sealed[g+crypto.GCMNonceSize : g+crypto.GCMNonceSize+crypto.CommitmentSize]),
				"ct":         h(sealed[g+crypto.GCMNonceSize+crypto.CommitmentSize:]),
				"sealed":     h(sealed),
			},
			Valid: true,
		})
	}
	ad := shareMetaAD(id)
	neg := []struct {
		name, label string
		key, ad     []byte
		sealed      []byte
	}{
		{"gcm: wrong key", "share", seq(0x01, crypto.KeySize), ad, basic},
		{"gcm: wrong label", "request-meta", key, ad, basic},
		{"gcm: modified ad", "share", key, shareMetaAD(seq(0x11, 16)), basic},
		{"gcm: unknown generation", "share", key, ad, withGeneration(basic, 2)},
		{"gcm: modified nonce", "share", key, ad, flip(basic, g)},
		{"gcm: modified commitment", "share", key, ad, flip(basic, g+crypto.GCMNonceSize)},
		{"gcm: modified ciphertext", "share", key, ad, flip(basic, g+crypto.GCMNonceSize+crypto.CommitmentSize)},
		{"gcm: modified tag", "share", key, ad, flip(basic, -1)},
		{"gcm: truncated by one byte", "share", key, ad, basic[:len(basic)-1]},
		{"gcm: shorter than overhead", "share", key, ad, basic[:crypto.GCMOverhead-1]},
	}
	for _, n := range neg {
		_, err := crypto.CAEADGCMOpen(n.key, n.label, n.ad, n.sealed)
		v, err := negative(n.name, map[string]string{"key": h(n.key), "label": n.label, "ad": h(n.ad), "sealed": h(n.sealed)}, err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}

// shareErrorNames maps the errors of core/sharelink to the error classes of share-link.json.
var shareErrorNames = map[sharelink.Error]string{
	sharelink.ErrLink:      "link",
	sharelink.ErrPassword:  "password",
	sharelink.ErrMeta:      "meta",
	sharelink.ErrContent:   "content",
	sharelink.ErrIntegrity: "integrity",
}

// shareRules maps the negative share-link vectors to the rule they violate (spec 08).
var shareRules = map[string]string{
	"meta and blob of another link (replay)": "SL-8", "blob of another link under its own meta": "SL-8",
	"expiry extended in meta": "SL-8", "view limit raised in meta": "SL-8", "password flag removed from meta": "SL-8",
	"meta with a KDF parameter": "SL-2", "meta version 2": "SL-8", "blob modified": "SL-8", "blob truncated": "SL-8",
	"wrong password": "SL-7", "password missing": "SL-6", "fragment with unknown mode": "SL-5",
	"fragment too short": "SL-5", "fragment with padding": "SL-5", "fragment with trailing bits": "SL-5",
	"content with unknown key": "SL-9", "content pad not zero": "SL-9",
}

// shareKeys recomputes K and A of a link from the spec text (08 §3), independently of core/sharelink, so that the
// generator can seal malformed contents.
func shareKeys(l sharelink.Link, password string) (k, a []byte, p []byte) {
	k, a, _, p = shareKeysMail(l, password)
	return k, a, p
}

// shareMode is the mode byte of a link (08 §2, 18 MC-1).
func shareMode(l sharelink.Link) byte {
	mode := byte(sharelink.ModePlain)
	if l.Password {
		mode = sharelink.ModePassword
	}
	if l.Email {
		mode += 2
	}
	return mode
}

// shareKeysMail also returns K_mail, the third output of the 96-byte HKDF (18 MC-2).
func shareKeysMail(l sharelink.Link, password string) (k, a, m, p []byte) {
	ikm := bytes.Clone(l.Key)
	mode := shareMode(l)
	if l.Password {
		salt := append(crypto.Label("share-password"), l.ID[:]...)
		pk, err := crypto.PBKDF2([]byte(password), salt, sharelink.Iterations, 32)
		if err != nil {
			panic(err)
		}
		p = pk
		ikm = append(ikm, pk...)
	}
	okm, err := crypto.HKDF(ikm, l.ID[:], append(crypto.Label("share-key"), mode), 96)
	if err != nil {
		panic(err)
	}
	return okm[:32], okm[32:64], okm[64:], p
}

// shareCase is one share-link vector before it becomes a Vector.
type shareCase struct {
	name, fragment, password string
	meta, blob               []byte
}

func (c shareCase) input() map[string]string {
	return map[string]string{"fragment": c.fragment, "password": c.password, "meta": h(c.meta), "blob": h(c.blob)}
}

// openShare runs the recipient side of core/sharelink on a case.
func openShare(c shareCase) (sharelink.Content, error) {
	l, err := sharelink.ParseFragment(c.fragment)
	if err != nil {
		return sharelink.Content{}, err
	}
	o, err := sharelink.NewOpener(l, c.password)
	if err != nil {
		return sharelink.Content{}, err
	}
	content, _, err := o.Open(c.meta, c.blob)
	return content, err
}

// The public test passphrases of share-link.json (the recipient types the precomposed form).
var (
	vectorPhrase      = "Grüße aus web-01"
	vectorWrongPhrase = "Grüße aus web-02"
)

func genShareLink() (*File, error) {
	f := &File{Construction: "share-link", Spec: "08 §2-§4 (SL-5…SL-9); CAEAD-GCM 01 §4",
		Notes: "fragment = base64url(mode || id || K_link) without padding; password is plain text (NFC is applied by " +
			"the recipient; the password vector uses a decomposed form); meta and blob are what the server returns; " +
			"outputs: key = K, access = A, verifier = V = H(LABEL(\"share-access\") || A), password_key = P, " +
			"content = the decrypted content encoding, title and fields (JSON) its decoded value"}
	content := sharelink.Content{Title: "WLAN web-01", Fields: []sharelink.Field{
		{Name: "SSID", Value: "web-01"},
		{Name: "Passwort", Value: "correct horse battery staple", Concealed: true},
		{Name: "Notiz", Value: "Grüße aus dem Büro"},
	}}
	o := sharelink.Options{Created: 1_800_000_000, Expires: 1_800_604_800, MaxViews: 1}
	plain, err := sharelink.Create(content, o)
	if err != nil {
		return nil, err
	}
	const typed = "Gru\u0308\u00dfe aus web-01" // decomposed: NFC turns it into "Grüße aus web-01"
	o.Password, o.MaxViews = typed, 3
	withPW, err := sharelink.Create(content, o)
	if err != nil {
		return nil, err
	}
	o.Password, o.MaxViews = "", 1
	other, err := sharelink.Create(sharelink.Content{Title: "other", Fields: []sharelink.Field{{Name: "x", Value: "y"}}}, o)
	if err != nil {
		return nil, err
	}
	fieldsJSON, err := json.Marshal(content.Fields)
	if err != nil {
		return nil, err
	}
	for _, s := range []struct {
		name     string
		share    *sharelink.Share
		password string
	}{{"without password", plain, ""}, {"with password (decomposed input, NFC)", withPW, vectorPhrase}} {
		c := shareCase{name: s.name, fragment: s.share.Link.Fragment(), password: s.password, meta: s.share.Meta, blob: s.share.Blob}
		got, err := openShare(c)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		if got.Title != content.Title {
			return nil, errors.New("title mismatch")
		}
		k, a, p := shareKeys(s.share.Link, s.password)
		pt, err := crypto.CAEADGCMOpen(k, "share", s.share.Meta, s.share.Blob)
		if err != nil {
			return nil, err
		}
		v := sharelink.Verifier(a)
		out := map[string]string{"key": h(k), "access": h(a), "verifier": h(v[:]), "content": h(pt),
			"title": content.Title, "fields": string(fieldsJSON), "id": h(s.share.Link.ID[:]),
			"link_key": h(s.share.Link.Key)}
		if p != nil {
			out["password_key"] = h(p)
		}
		f.Vectors = append(f.Vectors, Vector{Name: s.name, Input: c.input(), Output: out, Valid: true})
	}
	// The decomposed form opens too (only the plain-text representation differs).
	f.Vectors[1].Input["password"] = typed

	pk, _, _ := shareKeys(plain.Link, "")
	pf := plain.Link.Fragment()
	raw, _ := base64.RawURLEncoding.DecodeString(pf)
	mode0 := append([]byte{0x00}, raw[1:]...)
	reencode := func(src []byte, edit func(map[string]any)) []byte {
		m, err := sharelink.ParseMeta(src)
		if err != nil {
			panic(err)
		}
		mm := map[string]any{"v": m.V, "id": m.ID, "password": m.Password, "created": m.Created, "expires": m.Expires,
			"max_views": m.MaxViews}
		edit(mm)
		return mustCBOR(mm)
	}
	seal := func(body any) []byte {
		b, err := crypto.CAEADGCMSeal(pk, "share", plain.Meta, mustCBOR(body))
		if err != nil {
			panic(err)
		}
		return b
	}
	contentMap := func() map[string]any {
		return map[string]any{"v": uint64(1), "title": "t", "fields": []any{map[string]any{"name": "n", "value": "v",
			"concealed": false}}, "pad": []byte{}}
	}
	unknownKey := contentMap()
	unknownKey["extra"] = true
	badPad := contentMap()
	badPad["pad"] = []byte{0, 1}
	neg := []shareCase{
		{name: "meta and blob of another link (replay)", fragment: pf, meta: other.Meta, blob: other.Blob},
		{name: "blob of another link under its own meta", fragment: pf, meta: plain.Meta, blob: other.Blob},
		{name: "expiry extended in meta", fragment: pf, blob: plain.Blob,
			meta: reencode(plain.Meta, func(m map[string]any) { m["expires"] = uint64(1_800_604_801) })},
		{name: "view limit raised in meta", fragment: pf, blob: plain.Blob,
			meta: reencode(plain.Meta, func(m map[string]any) { m["max_views"] = uint64(100) })},
		{name: "password flag removed from meta", fragment: withPW.Link.Fragment(), password: vectorPhrase,
			blob: withPW.Blob, meta: reencode(withPW.Meta, func(m map[string]any) { m["password"] = false })},
		{name: "meta with a KDF parameter", fragment: pf, blob: plain.Blob,
			meta: reencode(plain.Meta, func(m map[string]any) { m["iterations"] = uint64(1) })},
		{name: "meta version 2", fragment: pf, blob: plain.Blob,
			meta: reencode(plain.Meta, func(m map[string]any) { m["v"] = uint64(2) })},
		{name: "blob modified", fragment: pf, meta: plain.Meta, blob: flip(plain.Blob, 60)},
		{name: "blob truncated", fragment: pf, meta: plain.Meta, blob: plain.Blob[:len(plain.Blob)-1]},
		{name: "wrong password", fragment: withPW.Link.Fragment(), password: vectorWrongPhrase, meta: withPW.Meta, blob: withPW.Blob},
		{name: "password missing", fragment: withPW.Link.Fragment(), meta: withPW.Meta, blob: withPW.Blob},
		{name: "fragment with unknown mode", fragment: base64.RawURLEncoding.EncodeToString(mode0), meta: plain.Meta, blob: plain.Blob},
		{name: "fragment too short", fragment: pf[:len(pf)-1], meta: plain.Meta, blob: plain.Blob},
		{name: "fragment with padding", fragment: pf[:len(pf)-1] + "=", meta: plain.Meta, blob: plain.Blob},
		{name: "fragment with trailing bits", fragment: pf[:len(pf)-1] + "B", meta: plain.Meta, blob: plain.Blob},
		{name: "content with unknown key", fragment: pf, meta: plain.Meta, blob: seal(unknownKey)},
		{name: "content pad not zero", fragment: pf, meta: plain.Meta, blob: seal(badPad)},
	}
	for _, c := range neg {
		_, err := openShare(c)
		if err == nil {
			return nil, fmt.Errorf("negative case %q was accepted", c.name)
		}
		var se sharelink.Error
		if !errors.As(err, &se) {
			return nil, fmt.Errorf("negative case %q: unexpected error %w", c.name, err)
		}
		f.Vectors = append(f.Vectors, Vector{Name: c.name, Input: c.input(), Valid: false, Error: shareErrorNames[se],
			Rule: shareRules[c.name]})
	}
	return shareMailVectors(f, content, string(fieldsJSON))
}

// shareMailVectors adds the email modes (18 §10): a share with email and password, whose outputs add mail_key =
// K_mail, mail = the sealed address E and address = what E opens to, and the same link with the email bit removed.
func shareMailVectors(f *File, content sharelink.Content, fieldsJSON string) (*File, error) {
	o := sharelink.Options{Created: 1_800_000_000, Expires: 1_800_604_800, MaxViews: 2, Password: vectorPhrase,
		Email: "Jo@Mail.Example.ORG"}
	s, err := sharelink.Create(content, o)
	if err != nil {
		return nil, err
	}
	c := shareCase{name: "with email and password (mode 4)", fragment: s.Link.Fragment(), password: vectorPhrase,
		meta: s.Meta, blob: s.Blob}
	if _, err := openShare(c); err != nil {
		return nil, err
	}
	k, a, m, p := shareKeysMail(s.Link, vectorPhrase)
	pt, err := crypto.CAEADGCMOpen(k, "share", s.Meta, s.Blob)
	if err != nil {
		return nil, err
	}
	addr, err := mailconfirm.Open(m, mailconfirm.KindShare, s.Link.ID, s.Mail)
	if err != nil {
		return nil, err
	}
	v := sharelink.Verifier(a)
	f.Vectors = append(f.Vectors, Vector{Name: c.name, Input: c.input(), Valid: true, Output: map[string]string{
		"key": h(k), "access": h(a), "verifier": h(v[:]), "content": h(pt), "title": content.Title,
		"fields": fieldsJSON, "id": h(s.Link.ID[:]), "link_key": h(s.Link.Key), "password_key": h(p),
		"mail_key": h(m), "mail": h(s.Mail), "address": addr}})
	noMail := s.Link
	noMail.Email = false
	n := shareCase{name: "email bit removed from the fragment", fragment: noMail.Fragment(), password: vectorPhrase,
		meta: s.Meta, blob: s.Blob}
	if _, err := openShare(n); !errors.Is(err, sharelink.ErrIntegrity) {
		return nil, fmt.Errorf("%s: %w", n.name, err)
	}
	f.Vectors = append(f.Vectors, Vector{Name: n.name, Input: n.input(), Valid: false, Error: "integrity", Rule: "MC-1"})
	return f, nil
}
