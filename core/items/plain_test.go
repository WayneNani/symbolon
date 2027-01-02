package items

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

func validRef() AttachmentRef {
	return AttachmentRef{ID: ID{1}, Name: "a.pdf", MediaType: "application/pdf", Length: 10, Chunks: 1,
		Hashes: []Hash{{2}}, Key: make([]byte, wrappedKeySize)}
}

// fullLogin uses every optional key a login allows.
func fullLogin() *Plain {
	return &Plain{
		Type: TypeLogin, Title: "Example", URLs: []string{"https://example.org"},
		Fields: []Field{{Kind: KindUsername, Label: "user", Value: "alice"}, {Kind: KindEmail, Value: "a@example.org"}},
		Notes:  "notes",
		TOTP: &TOTP{Secret: []byte("12345678901234567890"), Algorithm: TOTPSHA256, Digits: 8, Period: 60,
			Issuer: "Example", Account: "alice"},
		Passkey: &Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, UserName: "alice",
			PrivateKey: []byte{3}, Counter: 4, DeviceBound: true},
		Tags:        []string{"work"},
		Attachments: []AttachmentRef{validRef()},
		SignIn:      []SignIn{{Kind: SignInSecurityKey, Where: "key A"}},
	}
}

// ways returns n different ways to sign in.
func ways(n int) []SignIn {
	out := make([]SignIn, n)
	for i := range out {
		out[i] = SignIn{Kind: SignInSecurityKey, Where: strconv.Itoa(i)}
	}
	return out
}

// TestSignInDiff (HI-6): the diff names the kind of a way and shows its place.
func TestSignInDiff(t *testing.T) {
	a := &Plain{Type: TypeLogin, SignIn: []SignIn{{Kind: SignInPush, Where: "A"}, {Kind: SignInTOTP}}}
	b := &Plain{Type: TypeLogin, SignIn: []SignIn{{Kind: SignInTOTP}, {Kind: SignInPush, Where: "B"}, {Kind: SignInCodes}}}
	want := []Change{ch("signin:push", Removed, false, "A", ""), ch("signin:push", Added, false, "", "B"),
		ch("signin:codes", Added, false, "", "")}
	if got := Diff(a, b); !reflect.DeepEqual(got, want) {
		t.Fatalf("%d changes", len(got))
	}
}

// TestSameWay (IT-16): the case of a place does not count, its kind does.
func TestSameWay(t *testing.T) {
	w := SignIn{Kind: SignInPasskey, Where: "Schlüssel A"}
	for o, want := range map[*SignIn]bool{
		{Kind: SignInPasskey, Where: "SCHLÜSSEL a"}:     true,
		{Kind: SignInSecurityKey, Where: "Schlüssel A"}: false,
		{Kind: SignInPasskey, Where: "Schlüssel B"}:     false,
		{Kind: SignInCodes, Where: "Schlüssel A"}:       false,
		{Kind: SignInTOTP, Where: "Schlüssel B"}:        false,
	} {
		if w.Same(*o) != want {
			t.Errorf("%s in %q: %v", o.Kind, o.Where, !want)
		}
	}
}

func TestPlainSchema(t *testing.T) {
	long := func(n int) string { return strings.Repeat("x", n) }
	bad := string([]byte{0xff})
	ok := []*Plain{
		fullLogin(),
		{Type: TypeNote, Title: "n", Notes: "text", Fields: []Field{{Kind: KindHidden, Value: ""}}},
		{Type: TypeTOTP, TOTP: &TOTP{Secret: []byte{1}}},
		{Type: TypeTOTP, TOTP: &TOTP{Secret: []byte{1}, Algorithm: TOTPSHA1, Digits: 6}},
		{Type: TypeTOTP, TOTP: &TOTP{Secret: []byte{1}, Algorithm: TOTPSHA512, Digits: 7}},
		{Type: TypeCard, Fields: []Field{{Kind: KindCardNumber, Value: "4111"}, {Kind: KindCardCVV, Value: "123"}}},
		{Type: TypeIdentity, Fields: []Field{{Kind: KindGivenName, Value: "A"}, {Kind: KindAddress, Value: "B"}}},
		{Type: TypeSSHKey, Fields: []Field{{Kind: KindSSHPrivateKey, Value: "-----BEGIN"}}},
		{Type: TypeAPIKey, URLs: []string{"https://api.example.org"}, Fields: []Field{{Kind: KindAPIKey, Value: "k"}}},
		{Type: TypeFile, Attachments: []AttachmentRef{validRef()}},
		{Type: TypeTombstone},
		{Type: "future-type", Title: "t"},
		{Type: TypeLogin, SignIn: []SignIn{{Kind: SignInSecurityKey, Where: "A"}, {Kind: SignInSecurityKey, Where: "B"},
			{Kind: SignInPasskey, Where: "A"}, {Kind: SignInTOTP}, {Kind: SignInPush}, {Kind: SignInPhone}, {Kind: SignInEmail},
			{Kind: SignInCodes, Where: long(MaxSignInWhere)}, {Kind: SignInOther}}},
		{Type: TypeLogin, SignIn: ways(MaxSignIn)},
	}
	for i, p := range ok {
		if !p.Valid() {
			t.Errorf("valid plain %d (%s) rejected", i, p.Type)
		}
	}
	mut := func(fn func(*Plain)) *Plain { p := fullLogin(); fn(p); return p }
	ref := func(fn func(*AttachmentRef)) *Plain {
		return mut(func(p *Plain) { r := validRef(); fn(&r); p.Attachments = []AttachmentRef{r} })
	}
	invalid := map[string]*Plain{
		"type-empty":            {Type: ""},
		"type-too-long":         {Type: long(MaxName + 1)},
		"type-not-utf8":         {Type: bad},
		"key-not-allowed":       {Type: TypeNote, URLs: []string{"https://example.org"}},
		"tombstone-with-title":  {Type: TypeTombstone, Title: "x"},
		"required-missing":      {Type: TypeTOTP, Title: "x"},
		"file-without-att":      {Type: TypeFile, Title: "x"},
		"kind-not-allowed":      {Type: TypeNote, Fields: []Field{{Kind: KindPassword, Value: "x"}}},
		"title-too-long":        mut(func(p *Plain) { p.Title = long(MaxTitle + 1) }),
		"title-not-utf8":        mut(func(p *Plain) { p.Title = bad }),
		"EN-4/title-not-nfc":    mut(func(p *Plain) { p.Title = "Gru\u0308\u00dfe" }),
		"EN-4/url-not-nfc":      mut(func(p *Plain) { p.URLs = []string{"https://xn--\u212b.example"} }),
		"EN-4/field-not-nfc":    mut(func(p *Plain) { p.Fields[0].Value = "a\u0301\u0323" }),
		"EN-4/notes-not-nfc":    mut(func(p *Plain) { p.Notes = "e\u0301" }),
		"EN-4/rpid-not-nfc":     mut(func(p *Plain) { p.Passkey.RPID = "e\u0301.example" }),
		"EN-4/tag-not-nfc":      mut(func(p *Plain) { p.Tags = []string{"\u212b"} }),
		"EN-4/att-name-not-nfc": ref(func(r *AttachmentRef) { r.Name = "e\u0301.pdf" }),
		"urls-too-many":         mut(func(p *Plain) { p.URLs = make([]string, MaxURLs+1) }),
		"url-empty":             mut(func(p *Plain) { p.URLs = []string{""} }),
		"url-too-long":          mut(func(p *Plain) { p.URLs = []string{long(MaxURL + 1)} }),
		"fields-too-many":       mut(func(p *Plain) { p.Fields = make([]Field, MaxFields+1) }),
		"field-kind-empty":      mut(func(p *Plain) { p.Fields = []Field{{Value: "x"}} }),
		"field-label-too-long":  mut(func(p *Plain) { p.Fields[0].Label = long(MaxFieldLabel + 1) }),
		"field-value-too-long":  mut(func(p *Plain) { p.Fields[0].Value = long(MaxFieldValue + 1) }),
		"notes-not-utf8":        mut(func(p *Plain) { p.Notes = bad }),
		"totp-secret-empty":     mut(func(p *Plain) { p.TOTP.Secret = nil }),
		"totp-secret-long":      mut(func(p *Plain) { p.TOTP.Secret = make([]byte, MaxTOTPSecret+1) }),
		"totp-algorithm":        mut(func(p *Plain) { p.TOTP.Algorithm = "MD5" }),
		"totp-digits":           mut(func(p *Plain) { p.TOTP.Digits = 9 }),
		"totp-period":           mut(func(p *Plain) { p.TOTP.Period = MaxTOTPPeriod + 1 }),
		"totp-issuer":           mut(func(p *Plain) { p.TOTP.Issuer = long(MaxTOTPLabel + 1) }),
		"totp-account":          mut(func(p *Plain) { p.TOTP.Account = long(MaxTOTPLabel + 1) }),
		"passkey-credential":    mut(func(p *Plain) { p.Passkey.CredentialID = nil }),
		"passkey-rpid":          mut(func(p *Plain) { p.Passkey.RPID = "" }),
		"passkey-user-handle":   mut(func(p *Plain) { p.Passkey.UserHandle = make([]byte, MaxUserHandle+1) }),
		"passkey-user-name":     mut(func(p *Plain) { p.Passkey.UserName = long(MaxUserName + 1) }),
		"passkey-private-key":   mut(func(p *Plain) { p.Passkey.PrivateKey = nil }),
		"tags-too-many":         mut(func(p *Plain) { p.Tags = make([]string, MaxTags+1) }),
		"tag-too-long":          mut(func(p *Plain) { p.Tags = []string{long(MaxTag + 1)} }),
		"signin-too-many":       {Type: TypeLogin, SignIn: ways(MaxSignIn + 1)},
		"signin-no-kind":        {Type: TypeLogin, SignIn: []SignIn{{Where: "A"}}},
		"signin-unknown-kind":   {Type: TypeLogin, SignIn: []SignIn{{Kind: "sms"}}},
		"signin-where-too-long": {Type: TypeLogin, SignIn: []SignIn{{Kind: SignInPush, Where: long(MaxSignInWhere + 1)}}},
		"signin-where-not-nfc":  {Type: TypeLogin, SignIn: []SignIn{{Kind: SignInPush, Where: "e\u0301"}}},
		"signin-twice":          {Type: TypeLogin, SignIn: []SignIn{{Kind: SignInPush}, {Kind: SignInTOTP}, {Kind: SignInPush}}},
		"signin-on-a-note":      {Type: TypeNote, SignIn: ways(1)},
		"signin-unknown-type":   {Type: "future-type", SignIn: []SignIn{{}}},
		"attachments-too-many":  mut(func(p *Plain) { p.Attachments = make([]AttachmentRef, MaxAttachments+1) }),
		"attachment-duplicate":  mut(func(p *Plain) { p.Attachments = []AttachmentRef{validRef(), validRef()} }),
		"AT-3/name-empty":       ref(func(r *AttachmentRef) { r.Name = "" }),
		"AT-3/media-type-empty": ref(func(r *AttachmentRef) { r.MediaType = "" }),
		"AT-2/too-many-chunks":  ref(func(r *AttachmentRef) { r.Length = MaxChunks * ChunkSize; r.Chunks = MaxChunks + 1 }),
		"AT-2/chunk-count":      ref(func(r *AttachmentRef) { r.Chunks = 2 }),
		"AT-3/hash-count":       ref(func(r *AttachmentRef) { r.Hashes = nil }),
		"AT-K1/key-size":        ref(func(r *AttachmentRef) { r.Key = r.Key[1:] }),
	}
	for name, p := range invalid {
		if p.Valid() {
			t.Errorf("%s: accepted", name)
		}
		if _, err := p.encode(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: encode: %v", name, err)
		}
	}
}

func TestParsePlain(t *testing.T) { // IT-9, EN-2
	full := fullLogin()
	enc, err := full.encode()
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePlain(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Supported() || p.IsTombstone() || p.Title != "Example" || p.TOTP.Digits != 8 {
		t.Fatal("round trip lost data")
	}
	future := encode(t, &Plain{Type: "future", Title: "secret title", URLs: []string{"https://evil.example"}})
	p, err = ParsePlain(future)
	if err != nil {
		t.Fatal(err)
	}
	if p.Supported() || p.Title != "" || p.NetworkURLs() != nil {
		t.Fatal("unsupported item was interpreted")
	}
	tomb, _ := (&Plain{Type: TypeTombstone}).encode()
	if p, _ := ParsePlain(tomb); !p.IsTombstone() {
		t.Fatal("tombstone not recognised")
	}
	type extra struct {
		Type  string `cbor:"type"`
		Color string `cbor:"color"`
	}
	type emptyTitle struct {
		Type  string `cbor:"type"`
		Title string `cbor:"title"`
	}
	for name, b := range map[string][]byte{
		"too-large":      make([]byte, MaxPlain+1),
		"not-cbor":       {0xff},
		"EN-2/unknown":   encode(t, extra{Type: TypeLogin, Color: "red"}),
		"EN-2/empty-opt": encode(t, emptyTitle{Type: TypeLogin}),
		"schema":         encode(t, &Plain{Type: TypeNote, URLs: []string{"https://example.org"}}),
		"EN-4/non-nfc":   encode(t, &Plain{Type: TypeNote, Notes: "Gru\u0308\u00dfe"}),
	} {
		if _, err := ParsePlain(b); !errors.Is(err, ErrUnknownFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNetworkURLs(t *testing.T) { // IT-8
	p := fullLogin()
	p.Fields = append(p.Fields, Field{Kind: KindText, Value: "https://attacker.example/x"})
	u := p.NetworkURLs()
	if len(u) != 1 || u[0] != "https://example.org" {
		t.Fatalf("NetworkURLs = %v", u)
	}
	u[0] = "changed"
	if p.URLs[0] != "https://example.org" {
		t.Fatal("NetworkURLs returned the internal slice")
	}
}

func TestRedaction(t *testing.T) {
	p := fullLogin()
	for _, v := range []any{p, *p, p.Fields[0], p.TOTP, p.Passkey} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
			if s := fmt.Sprintf(verb, v); strings.Contains(s, "alice") || !strings.Contains(s, crypto.Redacted) {
				t.Fatalf("%s leaked: %s", verb, s)
			}
		}
	}
	var r redacted
	if r.String() != crypto.Redacted || r.GoString() != crypto.Redacted {
		t.Fatal("redacted methods")
	}
}

func TestMust(t *testing.T) {
	defer func() {
		if recover() != invariantPanic {
			t.Fatal("must did not panic with the invariant value")
		}
	}()
	must(0, errors.New("x"))
}

func TestAllowsKeyAndKind(t *testing.T) {
	cases := []struct {
		typ, key string
		want     bool
	}{
		{TypeLogin, "totp", true}, {TypeLogin, "ssh", false}, {TypeSSHKey, "ssh", true}, {TypeNote, "urls", false},
		{TypeAPIKey, "urls", true}, {TypeLogin, "trashed", false}, {"unknown", "title", false},
	}
	for _, c := range cases {
		if got := AllowsKey(c.typ, c.key); got != c.want {
			t.Errorf("AllowsKey(%s, %s) = %v", c.typ, c.key, got)
		}
	}
	if !AllowsKind(TypeLogin, KindPassword) || AllowsKind(TypeNote, KindPassword) || AllowsKind("unknown", KindText) {
		t.Fatal("AllowsKind")
	}
	if !AllowsKind(TypeCard, KindText) {
		t.Fatal("common kinds")
	}
}
