package requestlink

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

const now = 1_800_000_000

var (
	testFields = []Field{{Name: "Benutzer"}, {Name: "Passwort", Concealed: true}}
	testOwner  = Owner{Account: [IDSize]byte{1, 2, 3}, AK: crypto.Secret(bytes.Repeat([]byte{7}, 32)), Epoch: 3}
	testVault  = [IDSize]byte{9, 9, 9}
)

func opts(password string) Options {
	return Options{Purpose: "Zugang zum Kundenserver web-01", Fields: testFields, Password: password, Created: now,
		Expires: now + 7*86400, MaxSubmissions: 1, Vault: testVault}
}

func create(t testing.TB, o Options) *Request {
	t.Helper()
	r, err := Create(o, testOwner)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

func submitter(t testing.TB, l Link, password string) *Submitter {
	t.Helper()
	s, err := NewSubmitter(l, password)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// akOf is the requester's key lookup of the tests: only testOwner's epoch is held.
func akOf(epoch uint64) (crypto.Secret, bool) {
	if epoch != testOwner.Epoch {
		return nil, false
	}
	return testOwner.AK, true
}

func inbox(t testing.TB, r *Request) *Inbox {
	t.Helper()
	in, err := OpenState(r.State, r.Link.ID, testOwner.Account, akOf)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func TestRoundTrip(t *testing.T) {
	for _, password := range []string{"", "Zweiter Kanal 7"} {
		r := create(t, opts(password))
		if r.Link.Password != (password != "") || len(r.Link.Key) != KeySize {
			t.Fatal("link")
		}
		parsed, err := ParseFragment(r.Link.Fragment())
		if err != nil {
			t.Fatal(err)
		}
		if parsed.ID != r.Link.ID || !bytes.Equal(parsed.Key, r.Link.Key) || parsed.Pin != r.Link.Pin ||
			parsed.Password != r.Link.Password {
			t.Fatal("fragment round trip")
		}
		s := submitter(t, parsed, password)
		if Verifier(s.Access()) != r.Verifier {
			t.Fatal("verifier does not match the submitter's access secret")
		}
		terms, form, err := s.Open(r.Terms, r.Blob)
		if err != nil {
			t.Fatal(err)
		}
		if terms.MaxSubmissions != 1 || terms.Expires != now+7*86400 || terms.Password != r.Link.Password {
			t.Fatalf("terms = %+v", terms)
		}
		if form.Purpose != opts("").Purpose || len(form.Fields) != 2 || form.Fields[1] != testFields[1] {
			t.Fatalf("form = %+v", form)
		}
		if (len(r.Blob)-MinBlob)%PadBlock != 0 {
			t.Fatalf("blob length %d not padded", len(r.Blob))
		}
		enc, ct, err := s.Seal([]string{"admin", "é"}) // decomposed: normalised to NFC
		if err != nil {
			t.Fatal(err)
		}
		if len(enc) != EncSize || (len(ct)-16)%PadBlock != 0 {
			t.Fatalf("sizes %d %d", len(enc), len(ct))
		}
		in := inbox(t, r)
		if in.ID() != r.Link.ID || in.Vault() != testVault || in.Terms().Expires != terms.Expires ||
			in.Form().Purpose != form.Purpose {
			t.Fatal("inbox state")
		}
		values, err := in.Open(enc, ct)
		if err != nil {
			t.Fatal(err)
		}
		if len(values) != 2 || values[0] != "admin" || values[1] != "é" {
			t.Fatalf("values = %q", values)
		}
	}
}

func TestLinkURL(t *testing.T) {
	l := Link{Key: bytes.Repeat([]byte{0xff}, KeySize), Password: true}
	l.ID[0] = 0xfe
	u := l.URL("https://vault.example.org")
	if !strings.HasPrefix(u, "https://vault.example.org/request/#Av4") ||
		len(u) != len("https://vault.example.org/request/#")+FragmentLen {
		t.Fatal(u)
	}
}

func TestParseFragmentRejects(t *testing.T) {
	good := Link{Key: bytes.Repeat([]byte{1}, KeySize)}.Fragment()
	raw, _ := base64.RawURLEncoding.DecodeString(good)
	withMode := func(m byte) string {
		b := bytes.Clone(raw)
		b[0] = m
		return base64.RawURLEncoding.EncodeToString(b)
	}
	tests := map[string]string{
		"empty":                             "",
		"short":                             good[:FragmentLen-1],
		"long":                              good + "A",
		"invalid character":                 "!" + good[1:],
		"standard alphabet":                 "+" + good[1:],
		"padding":                           good[:FragmentLen-1] + "=",
		"line breaks":                       good[:FragmentLen-4] + "\r\n" + good[FragmentLen-4:FragmentLen-2],
		"carriage return":                   good[:FragmentLen-8] + "\r\r\r\r" + good[FragmentLen-8:FragmentLen-4],
		"line break decoding without error": "AX" + strings.Repeat("0", FragmentLen-4) + "\r0",
		"mode 0":                            withMode(0),
		"mode 5":                            withMode(5),
	}
	for name, s := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ParseFragment(s)
			wantErr(t, err, ErrLink)
		})
	}
	for _, m := range []byte{ModePlain, ModePassword, ModeEmail, ModeEmailPassword} {
		l, err := ParseFragment(withMode(m))
		if err != nil || l.Password != (m%2 == 0) || l.Email != (m > ModePassword) {
			t.Fatalf("mode %d: %v", m, err)
		}
		if l.Fragment() != withMode(m) {
			t.Fatalf("mode %d: round trip", m)
		}
	}
}

func validTerms() Terms {
	return Terms{V: 1, ID: make([]byte, IDSize), Created: now, Expires: now + 3600, MaxSubmissions: 1}
}

func TestParseTerms(t *testing.T) {
	good := validTerms()
	b, err := cbor.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseTerms(b); err != nil {
		t.Fatal(err)
	}
	edge := good
	edge.MaxSubmissions, edge.Expires = MaxSubmissions, now+MaxLifetime
	eb, _ := cbor.Marshal(edge)
	if _, err := ParseTerms(eb); err != nil {
		t.Fatalf("limits: %v", err)
	}
	mut := map[string]func(*Terms){
		"version":         func(m *Terms) { m.V = 2 },
		"short id":        func(m *Terms) { m.ID = m.ID[:15] },
		"no submissions":  func(m *Terms) { m.MaxSubmissions = 0 },
		"too many":        func(m *Terms) { m.MaxSubmissions = MaxSubmissions + 1 },
		"expired":         func(m *Terms) { m.Expires = m.Created },
		"lifetime":        func(m *Terms) { m.Expires = m.Created + MaxLifetime + 1 },
		"expires earlier": func(m *Terms) { m.Expires = m.Created - 1 },
	}
	for name, f := range mut {
		t.Run(name, func(t *testing.T) {
			m := validTerms()
			f(&m)
			b, _ := cbor.Marshal(m)
			_, err := ParseTerms(b)
			wantErr(t, err, ErrTerms)
		})
	}
	extra, _ := cbor.Marshal(map[string]any{"v": 1, "id": make([]byte, 16), "password": false, "created": now,
		"expires": now + 1, "max_submissions": 1, "kdf": 1})
	_, err = ParseTerms(extra)
	wantErr(t, err, ErrTerms)
	_, err = ParseTerms(make([]byte, MaxTerms+1))
	wantErr(t, err, ErrTerms)
}

// TestParseTermsSizeLimit: an oversized input is rejected before decoding, an input of exactly the limit reaches
// the decoder (it fails there for another reason).
func TestParseTermsSizeLimit(t *testing.T) {
	b, _ := cbor.Marshal(validTerms())
	padded := append(bytes.Clone(b), make([]byte, MaxTerms-len(b))...)
	_, err := ParseTerms(padded)
	wantErr(t, err, ErrTerms)
	allocs := testing.AllocsPerRun(10, func() { _, _ = ParseTerms(make([]byte, MaxTerms+1)) })
	if allocs > 1 {
		t.Fatalf("oversized terms allocate %v times", allocs)
	}
}

func TestCreateRejects(t *testing.T) {
	long := strings.Repeat("x", MaxPurpose+1)
	many := make([]Field, MaxFields+1)
	for i := range many {
		many[i] = Field{Name: string(rune('a' + i))}
	}
	tests := map[string]struct {
		mut  func(*Options)
		want error
	}{
		"empty purpose":       {func(o *Options) { o.Purpose = "" }, ErrForm},
		"long purpose":        {func(o *Options) { o.Purpose = long }, ErrForm},
		"purpose not NFC":     {func(o *Options) { o.Purpose = "é" }, ErrForm},
		"no fields":           {func(o *Options) { o.Fields = nil }, ErrForm},
		"too many fields":     {func(o *Options) { o.Fields = many }, ErrForm},
		"empty name":          {func(o *Options) { o.Fields = []Field{{Name: ""}} }, ErrForm},
		"long name":           {func(o *Options) { o.Fields = []Field{{Name: strings.Repeat("n", MaxName+1)}} }, ErrForm},
		"duplicate name":      {func(o *Options) { o.Fields = []Field{{Name: "a"}, {Name: "a"}} }, ErrForm},
		"form too large":      {func(o *Options) { o.Purpose = strings.Repeat("p", MaxPurpose); o.Fields = bigFields() }, ErrForm},
		"no submissions":      {func(o *Options) { o.MaxSubmissions = 0 }, ErrTerms},
		"lifetime":            {func(o *Options) { o.Expires = o.Created + MaxLifetime + 1 }, ErrTerms},
		"invalid password":    {func(o *Options) { o.Password = "\xff" }, ErrPassword},
		"too long password":   {func(o *Options) { o.Password = strings.Repeat("p", MaxPassword+1) }, ErrPassword},
		"password not NFC ok": {func(o *Options) { o.Password = "é" }, nil},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			o := opts("")
			tc.mut(&o)
			_, err := Create(o, testOwner)
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantErr(t, err, tc.want)
		})
	}
	_, err := Create(opts(""), Owner{AK: make(crypto.Secret, 31)})
	wantErr(t, err, ErrState)
	// Limits that are accepted.
	o := opts("")
	o.Purpose = strings.Repeat("p", MaxPurpose)
	o.Fields = []Field{{Name: strings.Repeat("n", MaxName)}}
	if _, err := Create(o, testOwner); err != nil {
		t.Fatalf("longest purpose and name: %v", err)
	}
	o.Fields = many[:MaxFields]
	if _, err := Create(o, testOwner); err != nil {
		t.Fatalf("most fields: %v", err)
	}
}

// bigFields returns MaxFields fields whose names make the form exceed MaxForm.
func bigFields() []Field {
	out := make([]Field, MaxFields)
	for i := range out {
		out[i] = Field{Name: strings.Repeat(string(rune('a'+i)), MaxName)}
	}
	return out
}

func TestPasswordRules(t *testing.T) {
	plain := create(t, opts(""))
	_, err := NewSubmitter(plain.Link, "unnecessary")
	wantErr(t, err, ErrPassword)
	pw := create(t, opts("geheim"))
	for _, bad := range []string{"", "\xff", strings.Repeat("p", MaxPassword+1)} {
		_, err := NewSubmitter(pw.Link, bad)
		wantErr(t, err, ErrPassword)
	}
	s := submitter(t, pw.Link, "falsch")
	_, _, err = s.Open(pw.Terms, pw.Blob)
	wantErr(t, err, ErrIntegrity)
	if _, err := NewSubmitter(pw.Link, strings.Repeat("p", MaxPassword)); err != nil {
		t.Fatalf("longest password: %v", err)
	}
}

// sealForm builds terms and a sealed form for a link with arbitrary form bytes (as a requester that the pin
// matches), so that the submitter's decoder sees a form that passed CAEAD and the pin.
func sealForm(t *testing.T, form []byte) (Link, []byte, []byte) {
	t.Helper()
	l := Link{Key: bytes.Repeat([]byte{4}, KeySize)}
	l.ID[0] = 5
	tm := validTerms()
	tm.ID = l.ID[:]
	terms, _ := cbor.Marshal(tm)
	k, err := deriveKeys(l, "")
	if err != nil {
		t.Fatal(err)
	}
	l.Pin = pinOf(terms, form)
	blob, err := crypto.CAEADGCMSeal(k.enc, labelMeta, terms, form)
	if err != nil {
		t.Fatal(err)
	}
	return l, terms, blob
}

func formBytes(t *testing.T, mut func(*formWire)) []byte {
	t.Helper()
	w := formWire{V: 1, KEM: KEMX25519, PK: crypto.GenerateRequestKey().Public(), Purpose: "p", Fields: testFields,
		Pad: []byte{}}
	mut(&w)
	b, err := cbor.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSubmitterRejects(t *testing.T) {
	r := create(t, opts(""))
	other := create(t, opts(""))
	pw := create(t, opts("geheim"))
	s := submitter(t, r.Link, "")
	otherTerms := func(mut func(*Terms)) []byte {
		tm, _ := ParseTerms(r.Terms)
		mut(&tm)
		b, _ := cbor.Marshal(tm)
		return b
	}
	tests := map[string]struct {
		terms, blob []byte
		want        error
	}{
		"bad terms":            {[]byte{0xa0}, r.Blob, ErrTerms},
		"other link's request": {other.Terms, other.Blob, ErrTerms},
		"password flag set":    {otherTerms(func(m *Terms) { m.Password = true }), r.Blob, ErrTerms},
		"longer expiry":        {otherTerms(func(m *Terms) { m.Expires++ }), r.Blob, ErrIntegrity},
		"more submissions":     {otherTerms(func(m *Terms) { m.MaxSubmissions = 5 }), r.Blob, ErrIntegrity},
		"flipped blob":         {r.Terms, flip(r.Blob, 50), ErrIntegrity},
		"truncated blob":       {r.Terms, r.Blob[:len(r.Blob)-1], ErrIntegrity},
		"empty blob":           {r.Terms, nil, ErrIntegrity},
		"oversized blob":       {r.Terms, make([]byte, MaxBlob+1), ErrIntegrity},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, _, err := s.Open(tc.terms, tc.blob)
			wantErr(t, err, tc.want)
		})
	}
	// Stripped password flag: the password link's terms with password=false do not match the link.
	ps := submitter(t, pw.Link, "geheim")
	tm, _ := ParseTerms(pw.Terms)
	tm.Password = false
	stripped, _ := cbor.Marshal(tm)
	_, _, err := ps.Open(stripped, pw.Blob)
	wantErr(t, err, ErrTerms)
	// A server that also holds the link seals a form with its own key under K_form: the pin catches it.
	k, _ := deriveKeys(r.Link, "")
	forged, err := encodeForm(crypto.GenerateRequestKey().Public(), "Zugang zum Kundenserver web-01", testFields)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := crypto.CAEADGCMSeal(k.enc, labelMeta, r.Terms, forged)
	_, _, err = s.Open(r.Terms, blob)
	wantErr(t, err, ErrPin)
	// Seal before a successful Open.
	_, _, err = submitter(t, r.Link, "").Seal([]string{"a", "b"})
	wantErr(t, err, ErrPayload)
}

func TestSubmitterFormDecoding(t *testing.T) {
	tests := map[string]func(*formWire){
		"version":         func(w *formWire) { w.V = 2 },
		"suite":           func(w *formWire) { w.KEM = 2 },
		"short key":       func(w *formWire) { w.PK = w.PK[:31] },
		"small-order key": func(w *formWire) { w.PK = make([]byte, 32) },
		"no fields":       func(w *formWire) { w.Fields = nil },
		"non-zero pad":    func(w *formWire) { w.Pad = []byte{0, 1} },
		"purpose not NFC": func(w *formWire) { w.Purpose = "é" },
		"duplicate field": func(w *formWire) { w.Fields = []Field{{Name: "x"}, {Name: "x"}} },
	}
	for name, mut := range tests {
		t.Run(name, func(t *testing.T) {
			l, terms, blob := sealForm(t, formBytes(t, mut))
			_, _, err := submitter(t, l, "").Open(terms, blob)
			wantErr(t, err, ErrForm)
		})
	}
	l, terms, blob := sealForm(t, []byte{0xa0})
	_, _, err := submitter(t, l, "").Open(terms, blob)
	wantErr(t, err, ErrForm)
	l, terms, blob = sealForm(t, formBytes(t, func(*formWire) {}))
	if _, _, err := submitter(t, l, "").Open(terms, blob); err != nil {
		t.Fatalf("unpadded valid form: %v", err)
	}
}

func TestSealRejects(t *testing.T) {
	r := create(t, opts(""))
	s := submitter(t, r.Link, "")
	if _, _, err := s.Open(r.Terms, r.Blob); err != nil {
		t.Fatal(err)
	}
	half := strings.Repeat("v", MaxPayload/2)
	for name, values := range map[string][]string{
		"too few":       {"a"},
		"too many":      {"a", "b", "c"},
		"invalid UTF-8": {"a", "\xff"},
		"long value":    {"a", strings.Repeat("v", MaxValue+1)},
		"long payload":  {half[:MaxValue], half[:MaxValue]},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := s.Seal(values)
			wantErr(t, err, ErrPayload)
		})
	}
	if _, _, err := s.Seal([]string{"", strings.Repeat("v", MaxValue)}); err != nil {
		t.Fatalf("longest value: %v", err)
	}
}

func TestInboxRejects(t *testing.T) {
	r := create(t, opts(""))
	s := submitter(t, r.Link, "")
	if _, _, err := s.Open(r.Terms, r.Blob); err != nil {
		t.Fatal(err)
	}
	enc, ct, err := s.Seal([]string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	in := inbox(t, r)
	other := create(t, opts(""))
	os := submitter(t, other.Link, "")
	if _, _, err := os.Open(other.Terms, other.Blob); err != nil {
		t.Fatal(err)
	}
	oenc, oct, _ := os.Seal([]string{"a", "b"})
	tests := map[string][2][]byte{
		"flipped ct":                 {enc, flip(ct, 3)},
		"flipped enc":                {flip(enc, 3), ct},
		"other request's submission": {oenc, oct},
		"oversized ct":               {enc, make([]byte, MaxCiphertext+1)},
		"empty":                      {nil, nil},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := in.Open(tc[0], tc[1])
			wantErr(t, err, ErrSubmission)
		})
	}
	// Payloads that open but do not decode (a submitter that does not follow 18 §6).
	payload := func(v any) [2][]byte {
		b, _ := cbor.Marshal(v)
		e, c, err := crypto.RequestSeal(in.form.Key, submitInfo(in.id), in.pin[:], b)
		if err != nil {
			t.Fatal(err)
		}
		return [2][]byte{e, c}
	}
	for name, tc := range map[string][2][]byte{
		"not CBOR":     payload([]byte{}),
		"version":      payload(payloadWire{V: 2, Values: []string{"a", "b"}, Pad: []byte{}}),
		"count":        payload(payloadWire{V: 1, Values: []string{"a"}, Pad: []byte{}}),
		"not NFC":      payload(payloadWire{V: 1, Values: []string{"a", "é"}, Pad: []byte{}}),
		"long value":   payload(payloadWire{V: 1, Values: []string{"a", strings.Repeat("v", MaxValue+1)}, Pad: []byte{}}),
		"non-zero pad": payload(payloadWire{V: 1, Values: []string{"a", "b"}, Pad: []byte{1}}),
		"unknown key":  payload(map[string]any{"v": 1, "values": []string{"a", "b"}, "pad": []byte{}, "from": "x"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := in.Open(tc[0], tc[1])
			wantErr(t, err, ErrSubmission)
		})
	}
	ok := payload(payloadWire{V: 1, Values: []string{"a", strings.Repeat("v", MaxValue)}, Pad: []byte{}})
	if _, err := in.Open(ok[0], ok[1]); err != nil {
		t.Fatalf("unpadded payload with the longest value: %v", err)
	}
}

// wrapState stores an arbitrary state for request id under testOwner (a requester bug or an old client).
func wrapState(t *testing.T, id [IDSize]byte, st any, epoch uint64) []byte {
	t.Helper()
	pt, err := cbor.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	ad, _ := cbor.Marshal(stateAD{Account: testOwner.Account[:], AKEpoch: epoch, Request: id[:]})
	w, err := crypto.Wrap(testOwner.AK, labelState, ad, pt)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := cbor.Marshal(storedWire{AKEpoch: epoch, Wrapped: w})
	return b
}

func TestOpenStateRejects(t *testing.T) {
	r := create(t, opts(""))
	other := create(t, opts(""))
	var sw storedWire
	if err := cbor.Unmarshal(r.State, &sw); err != nil {
		t.Fatal(err)
	}
	ak, _ := akOf(testOwner.Epoch)
	ad, _ := cbor.Marshal(stateAD{Account: testOwner.Account[:], AKEpoch: sw.AKEpoch, Request: r.Link.ID[:]})
	pt, err := crypto.Unwrap(ak, labelState, ad, sw.Wrapped)
	if err != nil {
		t.Fatal(err)
	}
	var st stateWire
	if err := cbor.Unmarshal(pt, &st); err != nil {
		t.Fatal(err)
	}
	mutState := func(mut func(*stateWire)) []byte {
		c := st
		mut(&c)
		return wrapState(t, r.Link.ID, c, testOwner.Epoch)
	}
	moved, _ := cbor.Marshal(storedWire{AKEpoch: 4, Wrapped: sw.Wrapped})
	tests := map[string]struct {
		stored  []byte
		id      [IDSize]byte
		account [IDSize]byte
	}{
		"oversized":             {make([]byte, MaxState+1), r.Link.ID, testOwner.Account},
		"not CBOR":              {[]byte{0xff}, r.Link.ID, testOwner.Account},
		"epoch not held":        {moved, r.Link.ID, testOwner.Account},
		"other request's state": {other.State, r.Link.ID, testOwner.Account},
		"other account":         {r.State, r.Link.ID, [IDSize]byte{8}},
		"flipped wrap":          {mutStored(t, sw, func(w *storedWire) { w.Wrapped = flip(w.Wrapped, 40) }), r.Link.ID, testOwner.Account},
		"state not CBOR":        {wrapState(t, r.Link.ID, "x", testOwner.Epoch), r.Link.ID, testOwner.Account},
		"version":               {mutState(func(s *stateWire) { s.V = 2 }), r.Link.ID, testOwner.Account},
		"short vault":           {mutState(func(s *stateWire) { s.Vault = s.Vault[:15] }), r.Link.ID, testOwner.Account},
		"short key":             {mutState(func(s *stateWire) { s.SK = s.SK[:31] }), r.Link.ID, testOwner.Account},
		"bad terms":             {mutState(func(s *stateWire) { s.Terms = []byte{0xa0} }), r.Link.ID, testOwner.Account},
		"other terms":           {mutState(func(s *stateWire) { s.Terms = other.Terms }), r.Link.ID, testOwner.Account},
		"bad form":              {mutState(func(s *stateWire) { s.Form = []byte{0xa0} }), r.Link.ID, testOwner.Account},
		"key of another form":   {mutState(func(s *stateWire) { s.SK = bytes.Repeat([]byte{3}, 32) }), r.Link.ID, testOwner.Account},
		"oversized form": {mutState(func(s *stateWire) {
			k, _ := crypto.RequestKeyFromBytes(s.SK)
			s.Form = formBytes(t, func(w *formWire) { w.PK = k.Public(); w.Pad = make([]byte, MaxForm) })
		}), r.Link.ID, testOwner.Account},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := OpenState(tc.stored, tc.id, tc.account, akOf)
			wantErr(t, err, ErrState)
		})
	}
}

func mutStored(t *testing.T, sw storedWire, mut func(*storedWire)) []byte {
	t.Helper()
	c := sw
	mut(&c)
	b, err := cbor.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPadding(t *testing.T) {
	for _, k := range []int{0, 23, 24, 255, 256, 1000} {
		n := 300 + k
		p := padLen(n)
		if (n-1+byteStringHeader(p)+p)%PadBlock != 0 {
			t.Fatalf("padLen(%d) = %d", n, p)
		}
	}
	for k, want := range map[int]int{0: 1, 23: 1, 24: 2, 255: 2, 256: 3} {
		if byteStringHeader(k) != want {
			t.Fatalf("header(%d)", k)
		}
	}
}

func TestMustPanics(t *testing.T) {
	defer func() {
		if recover() != invariantPanic {
			t.Fatal("must did not panic with the invariant marker")
		}
	}()
	must(0, errors.New("x"))
}

func TestErrorText(t *testing.T) {
	if ErrPin.Error() != string(ErrPin) {
		t.Fatal(ErrPin.Error())
	}
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}
