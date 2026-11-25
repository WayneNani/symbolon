package testvectors

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/requestlink"
)

// requestErrorNames maps the errors of core/requestlink to the error classes of request-link.json.
var requestErrorNames = map[requestlink.Error]string{
	requestlink.ErrLink:      "link",
	requestlink.ErrPassword:  "password",
	requestlink.ErrTerms:     "terms",
	requestlink.ErrForm:      "form",
	requestlink.ErrIntegrity: "integrity",
	requestlink.ErrPin:       "pin",
	requestlink.ErrPayload:   "payload",
}

// requestRules maps the negative request-link vectors to the rule they violate (spec 18).
var requestRules = map[string]string{
	"terms and blob of another request (replay)": "RL-8", "blob of another request under its own terms": "RL-8",
	"expiry extended in terms": "RL-8", "submission limit raised in terms": "RL-8",
	"password flag removed from terms": "RL-8", "terms with a KDF parameter": "RL-8", "terms version 2": "RL-8",
	"blob modified": "RL-8", "blob truncated": "RL-8", "wrong password": "RL-7", "password missing": "RL-6",
	"fragment with unknown mode": "RL-5", "fragment too short": "RL-5", "fragment with padding": "RL-5",
	"form with the server's key (link known to the server)": "RL-1",
	"pin of another request in the fragment":                "RL-1", "form with an unknown key": "RL-9",
	"form pad not zero": "RL-9", "form with a small-order key": "RL-9", "form with suite 2": "RL-20",
	"values: one too few": "RL-11", "values: one too many": "RL-11",
}

// requestCase is one request-link vector before it becomes a Vector.
type requestCase struct {
	name, fragment, password string
	terms, blob              []byte
	values                   []string
}

func (c requestCase) input() map[string]string {
	in := map[string]string{"fragment": c.fragment, "password": c.password, "terms": h(c.terms), "blob": h(c.blob)}
	if c.values != nil {
		b, err := json.Marshal(c.values)
		if err != nil {
			panic(err)
		}
		in["values"] = string(b)
	}
	return in
}

// submitRequest runs the submitter side of core/requestlink on a case (open and, with values, seal).
func submitRequest(c requestCase) (*requestlink.Submitter, requestlink.Form, error) {
	l, err := requestlink.ParseFragment(c.fragment)
	if err != nil {
		return nil, requestlink.Form{}, err
	}
	s, err := requestlink.NewSubmitter(l, c.password)
	if err != nil {
		return nil, requestlink.Form{}, err
	}
	_, form, err := s.Open(c.terms, c.blob)
	if err != nil {
		return nil, requestlink.Form{}, err
	}
	if c.values != nil {
		_, _, err = s.Seal(c.values)
	}
	return s, form, err
}

// requestKeys recomputes K_form, A and P of a link from the spec text (18 §4), independently of core/requestlink.
func requestKeys(l requestlink.Link, password string) (k, a, p []byte) {
	k, a, _, p = requestKeysMail(l, password)
	return k, a, p
}

// requestMode is the mode byte of a link (18 §3, MC-1).
func requestMode(l requestlink.Link) byte {
	mode := byte(requestlink.ModePlain)
	if l.Password {
		mode = requestlink.ModePassword
	}
	if l.Email {
		mode += 2
	}
	return mode
}

// requestKeysMail also returns K_mail, the third output of the 96-byte HKDF (18 MC-2).
func requestKeysMail(l requestlink.Link, password string) (k, a, m, p []byte) {
	ikm := bytes.Clone(l.Key)
	mode := requestMode(l)
	if l.Password {
		pk, err := crypto.PBKDF2([]byte(password), append(crypto.Label("request-password"), l.ID[:]...),
			requestlink.Iterations, 32)
		if err != nil {
			panic(err)
		}
		p = pk
		ikm = append(ikm, pk...)
	}
	okm, err := crypto.HKDF(ikm, l.ID[:], append(crypto.Label("request-key"), mode), 96)
	if err != nil {
		panic(err)
	}
	return okm[:32], okm[32:64], okm[64:], p
}

// requestPin is H(LABEL("request-pin") ‖ H(terms) ‖ H(form)) from the spec text (18 §3).
func requestPin(terms, form []byte) []byte {
	th, fh := crypto.Hash(terms), crypto.Hash(form)
	p := crypto.Hash(crypto.Label("request-pin"), th[:], fh[:])
	return p[:]
}

// fragmentOf encodes mode ‖ id ‖ K_link ‖ pin.
func fragmentOf(l requestlink.Link, pin []byte) string {
	b := append([]byte{requestMode(l)}, l.ID[:]...)
	b = append(append(b, l.Key...), pin...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// The fixed requester of request-link.json.
var (
	requestAccount = seq(0x30, 16)
	requestAK      = seq(0x40, 32)
	requestVault   = seq(0x50, 16)
)

const requestAKEpoch = 2

func genRequestLink(reset func(uint64)) (*File, error) {
	f := &File{Construction: "request-link", Spec: "18 §3-§6 (RL-1, RL-5…RL-11, RL-20); CAEAD-GCM 01 §4; HPKE RFC 9180",
		Notes: "fragment = base64url(mode || id || K_link || pin) without padding (108 characters, no unused bits); password is plain text (NFC is applied " +
			"by the submitter; the password vector uses a decomposed form); terms and blob are what the server returns; " +
			"values (JSON) are what the submitter types (NFC applied before encoding). outputs: key = K_form, access = A, " +
			"verifier = V, password_key = P, pin, form = the decrypted form encoding, pk, purpose and fields (JSON) its " +
			"decoded value, payload = CBOR {v, values, pad}, enc and ct = HPKE suite 1 (DHKEM(X25519, HKDF-SHA256), " +
			"HKDF-SHA256, AES-256-GCM, base mode) of the payload to pk with info = LABEL(\"request\") || id and aad = pin, " +
			"sealed with the ephemeral X25519 scalar eph; sk is the requester's private scalar. state, ak, account and " +
			"ak_epoch are the requester's stored state and the key it is wrapped under (18 §5, checked by Go only)."}
	owner := requestlink.Owner{AK: requestAK, Epoch: requestAKEpoch}
	copy(owner.Account[:], requestAccount)
	fields := []requestlink.Field{{Name: "Benutzer"}, {Name: "Passwort", Concealed: true}, {Name: "Notiz"}}
	o := requestlink.Options{Purpose: "Zugang zum Kundenserver web-01 (Grüße an das Büro)", Fields: fields,
		Created: 1_800_000_000, Expires: 1_800_604_800, MaxSubmissions: 1}
	copy(o.Vault[:], requestVault)
	plain, err := requestlink.Create(o, owner)
	if err != nil {
		return nil, err
	}
	const typed = "Grüße aus web-01" // decomposed: NFC turns it into "Grüße aus web-01"
	o.Password, o.MaxSubmissions = typed, 3
	withPW, err := requestlink.Create(o, owner)
	if err != nil {
		return nil, err
	}
	o.Password, o.MaxSubmissions, o.Purpose = "", 1, "other"
	other, err := requestlink.Create(o, owner)
	if err != nil {
		return nil, err
	}
	fieldsJSON, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	values := []string{"admin", "correct horse battery staple", "Grüße"} // the last value is decomposed
	for i, s := range []struct {
		name     string
		req      *requestlink.Request
		password string
	}{{"without password", plain, ""}, {"with password (decomposed input, NFC)", withPW, vectorPhrase}} {
		v, err := requestVector(s.name, s.req, s.password, values, string(fieldsJSON), reset, uint64(100+i))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		f.Vectors = append(f.Vectors, v)
	}
	f.Vectors[1].Input["password"] = typed
	neg, err := requestNegatives(plain, withPW, other, values)
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, neg...)
	// Email confirmation (18 §10): a request with email and password; mail is the sealed address E, mail_key K_mail.
	o.Password, o.MaxSubmissions, o.Purpose, o.Email = typed, 1, "Zugang mit E-Mail-Bestätigung", "Jo@Mail.Example.ORG"
	withMail, err := requestlink.Create(o, owner)
	if err != nil {
		return nil, err
	}
	v, err := requestVector("with email and password (mode 4)", withMail, vectorPhrase, values, string(fieldsJSON), reset, 102)
	if err != nil {
		return nil, err
	}
	_, _, mk, _ := requestKeysMail(withMail.Link, vectorPhrase)
	addr, err := mailconfirm.Open(mk, mailconfirm.KindRequest, withMail.Link.ID, withMail.Mail)
	if err != nil {
		return nil, err
	}
	v.Output["mail_key"], v.Output["mail"], v.Output["address"] = h(mk), h(withMail.Mail), addr
	f.Vectors = append(f.Vectors, v)
	noMail := withMail.Link
	noMail.Email = false
	c := requestCase{name: "email bit removed from the fragment", fragment: fragmentOf(noMail, withMail.Link.Pin[:]),
		password: vectorPhrase, terms: withMail.Terms, blob: withMail.Blob}
	if _, _, err := submitRequest(c); !errors.Is(err, requestlink.ErrIntegrity) {
		return nil, fmt.Errorf("%s: %w", c.name, err)
	}
	f.Vectors = append(f.Vectors, Vector{Name: c.name, Input: c.input(), Valid: false, Error: "integrity", Rule: "MC-1"})
	return f, nil
}

// requestVector builds a valid vector: the submitter's intermediate values and a submission sealed with a known
// ephemeral key. The ephemeral scalar is the first 32 bytes of the reset randomness; the generator checks that HPKE
// used exactly it (enc = X25519(eph, 9)), so a Go release that consumes randomness differently fails loudly.
func requestVector(name string, r *requestlink.Request, password string, values []string, fieldsJSON string,
	reset func(uint64), seed uint64) (Vector, error) {
	c := requestCase{name: name, fragment: r.Link.Fragment(), password: password, terms: r.Terms, blob: r.Blob}
	s, form, err := submitRequest(c)
	if err != nil {
		return Vector{}, err
	}
	k, a, p := requestKeys(r.Link, password)
	formPT, err := crypto.CAEADGCMOpen(k, "request-meta", r.Terms, r.Blob)
	if err != nil {
		return Vector{}, err
	}
	pin := requestPin(r.Terms, formPT)
	if !bytes.Equal(pin, r.Link.Pin[:]) {
		return Vector{}, errors.New("pin differs from the spec text")
	}
	reset(seed)
	eph := make([]byte, 32)
	_, _ = rand.Read(eph)
	reset(seed)
	enc, ct, err := s.Seal(values)
	if err != nil {
		return Vector{}, err
	}
	ek, err := ecdh.X25519().NewPrivateKey(eph)
	if err != nil {
		return Vector{}, err
	}
	if !bytes.Equal(ek.PublicKey().Bytes(), enc) {
		return Vector{}, errors.New("HPKE did not use the expected ephemeral key; regenerate with another approach")
	}
	sk, err := requestSK(r)
	if err != nil {
		return Vector{}, err
	}
	key, err := crypto.RequestKeyFromBytes(sk)
	if err != nil {
		return Vector{}, err
	}
	payload, err := crypto.RequestOpen(key, enc, append(crypto.Label("request"), r.Link.ID[:]...), pin, ct)
	if err != nil {
		return Vector{}, err
	}
	in := c.input()
	vb, _ := json.Marshal(values)
	in["values"] = string(vb)
	in["eph"] = h(eph)
	in["state"], in["ak"], in["account"] = h(r.State), h(requestAK), h(requestAccount)
	in["ak_epoch"] = fmt.Sprint(requestAKEpoch)
	v := crypto.Hash(crypto.Label("request-access"), a)
	out := map[string]string{"id": h(r.Link.ID[:]), "link_key": h(r.Link.Key), "pin": h(pin), "key": h(k),
		"access": h(a), "verifier": h(v[:]), "form": h(formPT), "pk": h(form.Key), "purpose": form.Purpose,
		"fields": fieldsJSON, "payload": h(payload), "enc": h(enc), "ct": h(ct), "sk": h(sk), "vault": h(requestVault)}
	if p != nil {
		out["password_key"] = h(p)
	}
	return Vector{Name: name, Input: in, Output: out, Valid: true}, nil
}

// requestSK unwraps the requester's private scalar from the stored state (18 §5), from the spec text.
func requestSK(r *requestlink.Request) ([]byte, error) {
	var stored struct {
		AKEpoch uint64 `cbor:"ak_epoch"`
		Wrapped []byte `cbor:"wrapped"`
	}
	if err := cbor.Unmarshal(r.State, &stored); err != nil {
		return nil, err
	}
	ad := mustCBOR(map[string]any{"account": requestAccount, "ak_epoch": stored.AKEpoch, "request": r.Link.ID[:]})
	pt, err := crypto.Unwrap(requestAK, "request-sk", ad, stored.Wrapped)
	if err != nil {
		return nil, err
	}
	var st struct {
		V     uint64 `cbor:"v"`
		SK    []byte `cbor:"sk"`
		Vault []byte `cbor:"vault"`
		Terms []byte `cbor:"terms"`
		Form  []byte `cbor:"form"`
	}
	if err := cbor.Unmarshal(pt, &st); err != nil {
		return nil, err
	}
	return st.SK, nil
}

func requestNegatives(plain, withPW, other *requestlink.Request, values []string) ([]Vector, error) {
	pf := plain.Link.Fragment()
	raw, _ := base64.RawURLEncoding.DecodeString(pf)
	mode0 := append([]byte{0x00}, raw[1:]...)
	k, _, _ := requestKeys(plain.Link, "")
	reencode := func(src []byte, edit func(map[string]any)) []byte {
		t, err := requestlink.ParseTerms(src)
		if err != nil {
			panic(err)
		}
		m := map[string]any{"v": t.V, "id": t.ID, "password": t.Password, "created": t.Created, "expires": t.Expires,
			"max_submissions": t.MaxSubmissions}
		edit(m)
		return mustCBOR(m)
	}
	formMap := func(pk []byte) map[string]any {
		return map[string]any{"v": uint64(1), "kem": uint64(1), "pk": pk, "purpose": "p",
			"fields": []any{map[string]any{"name": "n", "concealed": false}}, "pad": []byte{}}
	}
	// pinned builds a case whose form is sealed under K_form and whose fragment pins exactly this form: what a
	// requester (or a server that holds the link and the fragment) would produce.
	pinned := func(name string, form map[string]any) requestCase {
		fb := mustCBOR(form)
		blob, err := crypto.CAEADGCMSeal(k, "request-meta", plain.Terms, fb)
		if err != nil {
			panic(err)
		}
		return requestCase{name: name, fragment: fragmentOf(plain.Link, requestPin(plain.Terms, fb)), terms: plain.Terms,
			blob: blob}
	}
	serverKey := crypto.GenerateRequestKey().Public()
	forged, err := crypto.CAEADGCMSeal(k, "request-meta", plain.Terms, mustCBOR(formMap(serverKey)))
	if err != nil {
		return nil, err
	}
	unknownKey := formMap(serverKey)
	unknownKey["extra"] = true
	badPad := formMap(serverKey)
	badPad["pad"] = []byte{0, 1}
	smallOrder := formMap(make([]byte, 32))
	suite2 := formMap(serverKey)
	suite2["kem"] = uint64(2)
	otherPin := requestPin(other.Terms, []byte("x"))
	cases := []requestCase{
		{name: "terms and blob of another request (replay)", fragment: pf, terms: other.Terms, blob: other.Blob},
		{name: "blob of another request under its own terms", fragment: pf, terms: plain.Terms, blob: other.Blob},
		{name: "expiry extended in terms", fragment: pf, blob: plain.Blob,
			terms: reencode(plain.Terms, func(m map[string]any) { m["expires"] = uint64(1_800_604_801) })},
		{name: "submission limit raised in terms", fragment: pf, blob: plain.Blob,
			terms: reencode(plain.Terms, func(m map[string]any) { m["max_submissions"] = uint64(10) })},
		{name: "password flag removed from terms", fragment: withPW.Link.Fragment(), password: vectorPhrase,
			blob: withPW.Blob, terms: reencode(withPW.Terms, func(m map[string]any) { m["password"] = false })},
		{name: "terms with a KDF parameter", fragment: pf, blob: plain.Blob,
			terms: reencode(plain.Terms, func(m map[string]any) { m["iterations"] = uint64(1) })},
		{name: "terms version 2", fragment: pf, blob: plain.Blob,
			terms: reencode(plain.Terms, func(m map[string]any) { m["v"] = uint64(2) })},
		{name: "blob modified", fragment: pf, terms: plain.Terms, blob: flip(plain.Blob, 60)},
		{name: "blob truncated", fragment: pf, terms: plain.Terms, blob: plain.Blob[:len(plain.Blob)-1]},
		{name: "wrong password", fragment: withPW.Link.Fragment(), password: vectorWrongPhrase, terms: withPW.Terms,
			blob: withPW.Blob},
		{name: "password missing", fragment: withPW.Link.Fragment(), terms: withPW.Terms, blob: withPW.Blob},
		{name: "fragment with unknown mode", fragment: base64.RawURLEncoding.EncodeToString(mode0), terms: plain.Terms,
			blob: plain.Blob},
		{name: "fragment too short", fragment: pf[:len(pf)-1], terms: plain.Terms, blob: plain.Blob},
		{name: "fragment with padding", fragment: pf[:len(pf)-1] + "=", terms: plain.Terms, blob: plain.Blob},
		{name: "form with the server's key (link known to the server)", fragment: pf, terms: plain.Terms, blob: forged},
		{name: "pin of another request in the fragment", fragment: fragmentOf(plain.Link, otherPin), terms: plain.Terms,
			blob: plain.Blob},
		pinned("form with an unknown key", unknownKey),
		pinned("form pad not zero", badPad),
		pinned("form with a small-order key", smallOrder),
		pinned("form with suite 2", suite2),
		{name: "values: one too few", fragment: pf, terms: plain.Terms, blob: plain.Blob, values: values[:2]},
		{name: "values: one too many", fragment: pf, terms: plain.Terms, blob: plain.Blob,
			values: append(append([]string{}, values...), "x")},
	}
	var out []Vector
	for _, c := range cases {
		_, _, err := submitRequest(c)
		if err == nil {
			return nil, fmt.Errorf("negative case %q was accepted", c.name)
		}
		var re requestlink.Error
		if !errors.As(err, &re) {
			return nil, fmt.Errorf("negative case %q: unexpected error %w", c.name, err)
		}
		out = append(out, Vector{Name: c.name, Input: c.input(), Valid: false, Error: requestErrorNames[re],
			Rule: requestRules[c.name]})
	}
	return out, nil
}
