package importer

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

func TestBuilder(t *testing.T) {
	r := &Result{}
	b := newBuilder(items.TypeLogin)
	b.field(items.KindCompany, "", "ACME")     // not a login kind, not secret: text
	b.field(items.KindCardCVV, "CVV", "123")   // secret kind: hidden
	b.field(items.KindText, "empty", " \n")    // empty: dropped
	b.field(items.KindText, "bad", "a\xffb")   // invalid UTF-8 replaced
	b.tag(strings.Repeat("x", 200) + "/short") // long path: last component
	b.tag(strings.Repeat("y", items.MaxTag+1)) // long, no path: dropped
	b.tag("short")                             // duplicate
	b.tag("  ")                                // empty
	b.url("https://a.example")
	b.url("https://a.example") // duplicate
	b.url(" ")
	b.totp(&items.TOTP{Secret: []byte{1}}, "", "first")
	b.totp(&items.TOTP{Secret: []byte{2}}, "second otp", "v2")
	b.finish(r)
	p := r.Items[0].Plain
	if field(p, items.KindText, items.KindCompany) != "ACME" || field(p, items.KindHidden, "CVV") != "123" {
		t.Fatalf("kinds")
	}
	if field(p, items.KindText, "bad") != "a�b" || len(p.Fields) != 4 {
		t.Fatalf("fields %d", len(p.Fields))
	}
	if strings.Join(p.Tags, ",") != "short" || len(p.URLs) != 1 || p.Title != "a.example" {
		t.Fatalf("tags %v urls %v title %q", p.Tags, p.URLs, p.Title)
	}
	if !bytes.Equal(p.TOTP.Secret, []byte{1}) || field(p, items.KindHidden, "second otp") != "v2" {
		t.Fatal("second totp")
	}
	// a note has no TOTP; a file no fields
	n := newBuilder(items.TypeNote)
	n.totp(&items.TOTP{Secret: []byte{1}}, "", "seed")
	if field(&n.p, items.KindHidden, "TOTP") != "seed" {
		t.Fatal("totp on note")
	}
	f := newBuilder(items.TypeFile)
	f.field(items.KindText, "URL", "x")
	f.field(items.KindPassword, "", "y")
	if f.notesText() != "URL: x\n\npassword: y" || len(f.p.Fields) != 0 {
		t.Fatalf("file notes %q", f.notesText())
	}
	// fallback titles
	for in, want := range map[string]string{"https://h.example/x": "h.example", "%%": "Imported item", "relative": "Imported item"} {
		b := newBuilder(items.TypeLogin)
		b.p.URLs = []string{in}
		if got := b.fallbackTitle(); got != want {
			t.Fatalf("%s: %s", in, got)
		}
	}
	if got := newBuilder(items.TypeNote).fallbackTitle(); got != "Imported item" {
		t.Fatal(got)
	}
	// limits make a skip, emptiness too
	r = &Result{}
	big := newBuilder(items.TypeNote)
	big.title("Big")
	big.note(strings.Repeat("n", items.MaxPlain))
	big.finish(r)
	newBuilder(items.TypeNote).finish(r)
	if !hasNote(r.Skips, "Big", SkipLimits) || !hasNote(r.Skips, "", SkipEmpty) || len(r.Items) != 0 {
		t.Fatalf("%+v", r.Skips)
	}
}

func TestEmpty(t *testing.T) {
	cases := []func(b *builder){
		func(b *builder) { b.p.Title = "t" },
		func(b *builder) { b.p.Fields = []items.Field{{}} },
		func(b *builder) { b.p.URLs = []string{"u"} },
		func(b *builder) { b.p.TOTP = &items.TOTP{} },
		func(b *builder) { b.p.Passkey = &items.Passkey{} },
		func(b *builder) { b.atts = []Attachment{{}} },
		func(b *builder) { b.notes = []string{"n"} },
	}
	for i, c := range cases {
		b := newBuilder(items.TypeLogin)
		c(b)
		if b.empty() {
			t.Fatalf("case %d empty", i)
		}
	}
	if !newBuilder(items.TypeLogin).empty() {
		t.Fatal("empty")
	}
}

func TestFits(t *testing.T) {
	ok := &items.Plain{Type: items.TypeNote, Title: "x"}
	cases := []struct {
		p    *items.Plain
		want bool
	}{
		{ok, true},
		{&items.Plain{Type: items.TypeNote, Attachments: []items.AttachmentRef{{}}}, false},
		{&items.Plain{Type: items.TypeFile, Fields: []items.Field{{Kind: "text", Value: "v"}}}, false},
		{&items.Plain{Type: items.TypeNote, Fields: []items.Field{{Kind: items.KindPassword, Value: "v"}}}, false},
		{&items.Plain{Type: "future", Title: "x"}, false},
		{&items.Plain{Type: items.TypeFile, Title: "x"}, true},
	}
	for i, c := range cases {
		if fits(c.p) != c.want {
			t.Fatalf("case %d", i)
		}
	}
}

func TestParseOTP(t *testing.T) {
	cases := []struct {
		in   string
		ok   bool
		want items.TOTP
	}{
		{"JBSW Y3DP-EHPK3PXP==", true, items.TOTP{}},
		{"otpauth://totp/Issuer:acc?secret=JBSWY3DP&algorithm=SHA512&digits=7&period=45", true,
			items.TOTP{Algorithm: items.TOTPSHA512, Digits: 7, Period: 45, Issuer: "Issuer", Account: "acc"}},
		{"otpauth://totp/acc?secret=JBSWY3DP&issuer=Q&period=30", true, items.TOTP{Issuer: "Q", Account: "acc"}},
		{"otpauth://totp/acc?secret=JBSWY3DP&algorithm=sha256", true, items.TOTP{Algorithm: items.TOTPSHA256, Account: "acc"}},
		{"OTPAUTH://TOTP/x?secret=JBSWY3DP", true, items.TOTP{Account: "x"}},
		{"otpauth://hotp/x?secret=JBSWY3DP", false, items.TOTP{}},
		{"otpauth://totp/x?secret=", false, items.TOTP{}},
		{"otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5", false, items.TOTP{}},
		{"otpauth://totp/x?secret=JBSWY3DP&digits=5", false, items.TOTP{}},
		{"otpauth://totp/x?secret=JBSWY3DP&period=0", false, items.TOTP{}},
		{"otpauth://totp/x?secret=JBSWY3DP&period=301", false, items.TOTP{}},
		{"otpauth://totp/x?secret=JBSWY3DP&period=abc", false, items.TOTP{}},
		{"otpauth://totp/x?secret=JBSWY3DP&issuer=" + strings.Repeat("i", 257), false, items.TOTP{}},
		{"otpauth://totp/" + strings.Repeat("a", 257) + "?secret=JBSWY3DP", false, items.TOTP{}},
		{"otpauth://%zz", false, items.TOTP{}},
		{"!!", false, items.TOTP{}},
		{strings.Repeat("A", 210), false, items.TOTP{}},
	}
	for _, c := range cases {
		got := parseOTP(c.in)
		if (got != nil) != c.ok {
			t.Fatalf("%s: %v", c.in, got)
		}
		if got == nil {
			continue
		}
		if got.Algorithm != c.want.Algorithm || got.Digits != c.want.Digits || got.Period != c.want.Period ||
			got.Issuer != c.want.Issuer || got.Account != c.want.Account {
			t.Fatalf("%s: %+v", c.in, *got)
		}
	}
	if ErrFormat.Error() != string(ErrFormat) {
		t.Fatal("Error")
	}
}

func TestNestingOK(t *testing.T) {
	deep := strings.Repeat("[", MaxNesting)
	if !nestingOK([]byte(deep)) || nestingOK([]byte(deep+"{")) {
		t.Fatal("depth")
	}
	if !nestingOK([]byte(`["` + strings.Repeat("[", 100) + `\"[[[", "\\"]`)) {
		t.Fatal("strings are skipped")
	}
	if !nestingOK([]byte(strings.Repeat("[]", 100))) {
		t.Fatal("closing")
	}
}

func TestResultOverflow(t *testing.T) {
	r := &Result{Skips: make([]Note, MaxItems-1)}
	r.hint("h", "c")
	if r.overflow || len(r.Hints) != 1 {
		t.Fatal("last record")
	}
	r.partial("p", "c")
	b := newBuilder(items.TypeNote)
	b.title("x")
	b.finish(r)
	if !r.overflow || len(r.Items) != 0 {
		t.Fatal("overflow")
	}
}

func TestKDBXInternals(t *testing.T) {
	// node limit and refs
	if _, err := parseXML([]byte("<a><b/><c/></a>"), nil, 2); err != ErrTooLarge {
		t.Fatal(err)
	}
	if _, err := parseXML([]byte("<a><b/></a>"), nil, 2); err != nil {
		t.Fatal(err)
	}
	d := &kdbxDoc{binaries: [][]byte{{1}}}
	for _, ref := range []string{"x", "-1", "1", ""} {
		if d.binary(ref) != nil {
			t.Fatal(ref)
		}
	}
	if d.binary("0") == nil {
		t.Fatal("ref 0")
	}
	if _, ok, _ := xmlKeyFile([]byte("<Other><KeyFile/></Other>")); ok {
		t.Fatal("other root")
	}
	// typed values of the wrong size read as absent
	vd := &vdict{types: map[string]byte{"P": vdUInt32}, values: map[string][]byte{"P": {1, 0, 0, 0, 0}}}
	if vd.u32("P") != 0 {
		t.Fatal("size")
	}
	vd.values["P"] = []byte{1, 0, 0, 0}
	if vd.u32("P") != 1 {
		t.Fatal("u32")
	}
	// KeeAgent settings declared as UTF-16
	doc := `<?xml version="1.0" encoding="utf-16"?><EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey></EntrySettings>`
	s, ok := parseKeeAgent(utf16LE(doc))
	if !ok || !s.Allow {
		t.Fatal("utf-16")
	}
	// TimeOtp: the first secret field wins; base32 decodes
	en := &kdbxEntry{strs: map[string]string{"TimeOtp-Secret-Base32": "JBSWY3DP", "TimeOtp-Secret-Base64": "AQ=="}}
	secret, label := timeOtpSecret(en)
	if label != "TimeOtp-Secret-Base32" || len(secret) != 5 || len(en.strs) != 0 {
		t.Fatal("timeotp")
	}
}

func TestStreamInvalidItems(t *testing.T) {
	iso := record{K: recIsolation, Code: "x"}
	// a garbage item becomes a skip; the end count includes it
	b := frames(iso, record{K: recItem, Plain: []byte{1}}, record{K: recEnd, N: 1})
	got, err := ReadStream(bytes.NewReader(b), DefaultStreamLimits)
	noErr(t, err)
	if len(got.Result.Items) != 0 || !hasNote(got.Result.Skips, "", SkipInvalid) {
		t.Fatal("invalid item")
	}
	// the stream ends inside attachment data
	plain, _ := cbor.Marshal(&items.Plain{Type: items.TypeNote, Title: "n"})
	b = frames(iso, record{K: recItem, Plain: plain, Atts: []attMeta{{Name: "a", Type: "b", Size: 5}}})
	_, err = ReadStream(bytes.NewReader(b), DefaultStreamLimits)
	wantErr(t, err, ErrStream)
	// a plaintext with attachment references is refused by the parent
	ref := items.AttachmentRef{ID: items.ID{1}, Name: "a", MediaType: "b", Length: 0, Chunks: 1, Hashes: []items.Hash{{}},
		Key: make([]byte, crypto.KeySize+crypto.Overhead)}
	withRef, err := cbor.Marshal(&items.Plain{Type: items.TypeNote, Attachments: []items.AttachmentRef{ref}})
	noErr(t, err)
	if _, code := Validate(withRef, false, nil); code != SkipInvalid {
		t.Fatal(code)
	}
}

// TestWithoutDuplicates (IE-19): title, first username and first URL make a duplicate, of the vault or of the import.
func TestWithoutDuplicates(t *testing.T) {
	login := func(title, user, url string) *items.Plain {
		return &items.Plain{Title: title, URLs: []string{url, "https://second.example"}, Fields: []items.Field{
			{Kind: items.KindPassword, Value: "p"}, {Kind: items.KindUsername, Value: user},
			{Kind: items.KindUsername, Value: "second"}}}
	}
	there := []*items.Plain{login("a", "u", "x")}
	list := []Item{{Plain: login("a", "u", "x")}, {Plain: login("b", "u", "x")}, {Plain: login("a", "v", "x")},
		{Plain: login("a", "u", "y")}, {Plain: &items.Plain{Title: "a"}}, {Plain: &items.Plain{Title: "a"}}}
	write, dups := WithoutDuplicates(there, list, false)
	if len(write) != 4 || write[0].Plain.Title != "b" || !slices.Equal(dups, []string{"a", "a"}) {
		t.Errorf("%d items, duplicates %q", len(write), dups)
	}
	first := func(user string) Item {
		return Item{Plain: &items.Plain{Title: "c", Fields: []items.Field{{Kind: items.KindUsername, Value: user}}}}
	}
	if write, _ := WithoutDuplicates(nil, []Item{first("u"), first("v")}, false); len(write) != 2 {
		t.Errorf("%d items of two users", len(write))
	}
	if write, dups = WithoutDuplicates(there, list, true); len(write) != len(list) || dups == nil || len(dups) != 0 {
		t.Errorf("allowed: %d items, duplicates %q", len(write), dups)
	}
}
