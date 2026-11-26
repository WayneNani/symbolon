package importer

import (
	"archive/zip"
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

func TestBuilderBoundaries(t *testing.T) {
	b := newBuilder(items.TypeLogin)
	b.field(items.KindText, " L ", "v")
	exact := strings.Repeat("t", items.MaxTag)
	b.tag(exact)
	b.tag(strings.Repeat("x", items.MaxTag) + "/" + strings.Repeat("y", items.MaxTag)) // last component fits
	b.tag(strings.Repeat("z", items.MaxTag+1))
	b.note("  n  ")
	b.otp(&Result{}, "", "  ")
	if b.p.Fields[0].Label != "L" || len(b.p.Tags) != 2 || b.p.Tags[0] != exact || b.p.Tags[1] != strings.Repeat("y", items.MaxTag) {
		t.Fatalf("tags %d", len(b.p.Tags))
	}
	if b.notesText() != "n" || len(b.p.Fields) != 1 {
		t.Fatal("note or empty otp")
	}
	// a path of exactly the limit stays whole (only a longer one is cut to its last component)
	path := newBuilder(items.TypeLogin)
	exactPath := strings.Repeat("p", items.MaxTag-2) + "/q"
	path.tag(exactPath)
	if len(path.p.Tags) != 1 || path.p.Tags[0] != exactPath {
		t.Fatalf("path tag of the limit: %q", path.p.Tags)
	}
	r := &Result{}
	b.otp(r, "lbl", "not base32!")
	if field(&b.p, items.KindHidden, "lbl") != "not base32!" || len(r.Skips) != 1 {
		t.Fatal("bad otp")
	}
	n := newBuilder(items.TypeNote)
	n.totp(&items.TOTP{Secret: []byte{1}}, "", "seed")
	if n.p.TOTP != nil {
		t.Fatal("totp on a note")
	}
	// fits refuses references even when they are valid
	ref := items.AttachmentRef{ID: items.ID{1}, Name: "a", MediaType: "b", Chunks: 1, Hashes: []items.Hash{{}},
		Key: make([]byte, crypto.KeySize+crypto.Overhead)}
	if fits(&items.Plain{Type: items.TypeNote, Attachments: []items.AttachmentRef{ref}}) {
		t.Fatal("refs")
	}
}

func TestTOTPBoundaries(t *testing.T) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	if totpSecret(enc.EncodeToString(make([]byte, items.MaxTOTPSecret))) == nil {
		t.Fatal("128-byte secret")
	}
	cases := map[string]uint64{"1": 1, "300": 300, "15": 15, "30": 0}
	for p, want := range cases {
		var c otpConf
		if !c.setPeriod(p) || c.Period != want {
			t.Fatalf("period %s: %d", p, c.Period)
		}
	}
	var c otpConf
	c.Issuer, c.Account = strings.Repeat("i", items.MaxTOTPLabel), strings.Repeat("a", items.MaxTOTPLabel)
	if !c.labelsOK() {
		t.Fatal("labels at the limit")
	}
	c.Account += "a"
	if c.labelsOK() {
		t.Fatal("account over the limit")
	}
}

func TestNestingEscapes(t *testing.T) {
	deep := strings.Repeat("[", MaxNesting+1)
	cases := map[string]bool{
		`["\"` + deep + `"]`: true,  // an escaped quote does not end the string
		`["a"` + deep:        false, // a quote after a letter ends it
		`[" ` + deep + `"]`:  true,  // a space does not end it
		`[""]` + deep:        false,
		`["\\"` + deep:       false, // an escaped backslash does not escape the quote
	}
	for in, want := range cases {
		if nestingOK([]byte(in)) != want {
			t.Errorf("%.20q: %v", in, !want)
		}
	}
}

func TestParseBoundaries(t *testing.T) {
	_, err := Parse(FormatPPK, make([]byte, MaxInput), opts(""))
	wantErr(t, err, ErrFormat)
	l := DefaultKDFLimits.Allow(KDF{Kind: "argon2id", Memory: 1 << 30, Iterations: 3, Parallelism: 32})
	if l.ArgonMemory != 1<<30 || l.ArgonParallelism != 32 || l.ArgonIterations != 64 {
		t.Fatalf("%+v", l)
	}
}

func TestCXFGuards(t *testing.T) {
	_, err := Parse(FormatCXF, []byte(`{"version": {"major": 0}, "accounts": []}`), opts(""))
	wantErr(t, err, ErrUnsupported)
	two := `{"version": {"major": 1}, "accounts": [{"items": [{"title": "A", "credentials": []}]},
		{"items": [{"title": "B", "credentials": []}]}]}`
	r := mustParse(t, FormatCXF, []byte(two), opts(""))
	if len(r.Items) != 2 {
		t.Fatal("second account")
	}
}

func TestKDBXXMLGuards(t *testing.T) {
	if _, err := parseXML(nil, nil, 10); !errors.Is(err, ErrFormat) {
		t.Fatal("empty document", err)
	}
	group := func(depth int) kgroup {
		g := kgroup{name: "g", uuid: "Zw==", entries: []kentry{{strs: [][3]string{{"Title", "deep"}}}}}
		for range depth {
			g = kgroup{name: "g", uuid: "Zw==", groups: []kgroup{g}}
		}
		return g
	}
	cases := []struct {
		name, xml string
		want      error
		title     string
	}{
		{"root A", `<A><Root><Group><Entry><String><Key>Title</Key><Value>x</Value></String></Entry></Group></Root></A>`, ErrFormat, ""},
		{"v4 header hash ignored", kdbxXML("<HeaderHash>bogus</HeaderHash>", group(0)), nil, "deep"},
		{"groups at the limit", kdbxXML("", group(MaxGroupDepth)), nil, "deep"},
		{"no recycle bin, no uuid", `<KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value>kept</Value></String></Entry></Group></Root></KeePassFile>`, nil, "kept"},
		{"group uuid above the bin", kdbxXML("<RecycleBinUUID>Yg==</RecycleBinUUID>", kgroup{name: "z", uuid: "zzzz", entries: []kentry{{strs: [][3]string{{"Title", "kept"}}}}}), nil, "kept"},
	}
	for _, c := range cases {
		s := defaultSpec()
		s.xml = c.xml
		r, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		if c.want != nil {
			wantErr(t, err, c.want)
			continue
		}
		if err != nil {
			t.Fatal(c.name, err)
		}
		byTitle(t, r, c.title)
	}
	// exactly MaxKDBXBinaries in a KDBX 3.1 pool
	meta := "<Binaries>" + strings.Repeat(`<Binary ID="x"></Binary>`, MaxKDBXBinaries) + "</Binaries>"
	s := defaultSpec()
	s.major, s.cipher, s.rounds = 3, crypto.KDBXCipherAES256, 1
	s.xml = kdbxXML(meta, kgroup{name: "R", uuid: "cg=="})
	if _, err := Parse(FormatKDBX, s.write(t), opts("pw")); err != nil {
		t.Fatal("binaries at the limit", err)
	}
}

func TestKDBXFieldGuards(t *testing.T) {
	// a TOTP that fails keeps its secret as a hidden field; a 128-byte secret works
	s := defaultSpec()
	s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{
		{strs: [][3]string{{"Title", "bad"}, {"UserName", "u"}, {"TimeOtp-Secret", "x"}, {"TimeOtp-Length", "9"}}},
		{strs: [][3]string{{"Title", "long"}, {"UserName", "u"}, {"TimeOtp-Secret", strings.Repeat("s", items.MaxTOTPSecret)}}},
	}})
	r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
	if field(byTitle(t, r, "bad").Plain, items.KindHidden, "TimeOtp-Secret") != "78" {
		t.Fatal("hidden secret")
	}
	if byTitle(t, r, "long").Plain.TOTP == nil {
		t.Fatal("128-byte secret")
	}
	// attachments: a type without attachments, exactly the size limit, the running total
	res := &Result{}
	totp := newBuilder(items.TypeTOTP)
	addAttachment(res, totp, "x", nil)
	if len(totp.atts) != 0 {
		t.Fatal("totp attachment")
	}
	note := newBuilder(items.TypeNote)
	addAttachment(res, note, "exact", make([]byte, MaxAttachment))
	if len(note.atts) != 1 {
		t.Fatal("attachment at the limit")
	}
	res.attBytes = MaxAttachmentTotal - 1
	addAttachment(res, note, "one", []byte{1})
	addAttachment(res, note, "two", []byte{1})
	if len(note.atts) != 2 {
		t.Fatal("running total")
	}
}

func TestXMLKeyFileErrors(t *testing.T) {
	v1 := `<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>` + strings.Repeat("A", 44) + `</Data></Key></KeyFile>`
	if _, ok, _ := xmlKeyFile([]byte(strings.Repeat(" ", 600) + v1)); ok {
		t.Fatal("a key file element after 512 bytes")
	}
	if _, ok, _ := xmlKeyFile([]byte(`<A/><!-- <KeyFile -->`)); ok {
		t.Fatal("root A")
	}
	cases := map[string]error{
		`<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="00">zz</Data></Key></KeyFile>`:   ErrFormat,
		`<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="00">0000</Data></Key></KeyFile>`: ErrFormat,
		`<KeyFile><Meta><Version>3.0</Version></Meta></KeyFile>`:                                       ErrUnsupported,
		`<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>!</Data></Key></KeyFile>`:              ErrFormat,
		`<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>`:           ErrFormat,
	}
	for in, want := range cases {
		_, ok, err := xmlKeyFile([]byte(in))
		if !ok || !errors.Is(err, want) {
			t.Fatalf("%s: %v %v", in, ok, err)
		}
	}
}

func TestKeeAgentGuards(t *testing.T) {
	ed := sshFixtureKey(t)
	key := []byte(ed.MarshalOpenSSH("", nil))
	entry := kentry{strs: [][3]string{{"Title", "E"}, {"UserName", "u"}, {"Password", "pw-of-entry", "p"}},
		bins: [][2]string{{keeAgentSettings, "0"}, {"k", "1"}}}
	valid := string(keeAgentDoc("k", "attachment", false))
	padded := strings.Replace(valid, "<EntrySettings>", "<EntrySettings>"+strings.Repeat(" ", maxKeeAgentSettings), 1)
	exact := strings.Replace(valid, "<EntrySettings>", "<EntrySettings>"+strings.Repeat(" ", maxKeeAgentSettings-len(valid)), 1)
	unclosed := strings.TrimSuffix(valid, "</EntrySettings>")
	cases := []struct {
		name, settings string
		keyData        []byte
		want           string
	}{
		{"selected type before attachment", strings.Replace(valid, ">attachment<", ">aaa<", 1), key, items.TypeLogin},
		{"settings over the limit", padded, key, items.TypeLogin},
		{"settings at the limit", exact, key, items.TypeSSHKey},
		{"unclosed settings", unclosed, key, items.TypeLogin},
		{"key that does not open", valid, []byte(ppkPrefix + "3: junk"), items.TypeLogin},
	}
	for _, c := range cases {
		s := defaultSpec()
		s.binaries = [][]byte{[]byte(c.settings), c.keyData}
		s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{entry}})
		r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
		e := byTitle(t, r, "E")
		if e.Plain.Type != c.want {
			t.Fatalf("%s: %s", c.name, e.Plain.Type)
		}
		if e.Plain.Type == items.TypeSSHKey {
			if field(e.Plain, items.KindHidden, "Password") != "" {
				t.Fatal("the passphrase is also a field")
			}
		}
		if c.name == "key that does not open" {
			if len(e.Attachments) != 1 || e.Attachments[0].Name != "k" {
				t.Fatal("key file kept as attachment")
			}
		}
	}
	// a PPK above the hard Argon2 limit is refused as such, not offered for confirmation
	ppk, _ := crypto.MarshalPPK(ed, "", []byte("pw"), 3, &crypto.Argon2Params{Variant: crypto.Argon2id, Memory: 64,
		Iterations: 1, Parallelism: 1, Salt: []byte("12345678")})
	huge := strings.Replace(ppk, "Argon2-Memory: 64", "Argon2-Memory: 4194304", 1)
	_, err := Parse(FormatPPK, []byte(huge), opts("pw"))
	wantErr(t, err, ErrKDFLimit)
}

func TestOnePUXGuards(t *testing.T) {
	data := opExport(t, []any{opItemJSON("L", "active", "001", map[string]any{"password": "p",
		"sections": []any{map[string]any{"fields": []any{sectionField("", "concealed", "c2"), sectionField("f", "file", map[string]any{"fileName": "a", "documentId": "d"})}}}})})
	// a file entry with an unsupported method
	z := zipOf(t, zfile{name: "export.data", data: data}, zfile{name: "files/d__a", data: []byte("x"), method: zip.Store})
	_, err := Parse(Format1PUX, withMethodAt(z, "files/d__a", 99), opts(""))
	wantErr(t, err, ErrFormat)
	// a file field whose file is missing
	_, err = Parse(Format1PUX, zipOf(t, zfile{name: "export.data", data: data}), opts(""))
	wantErr(t, err, ErrFormat)
	r := mustParse(t, Format1PUX, zipOf(t, zfile{name: "export.data", data: data}, zfile{name: "files/d__a", data: []byte("x")}), opts(""))
	if field(byTitle(t, r, "L").Plain, items.KindHidden, "") != "c2" {
		t.Fatal("unlabelled concealed field")
	}
	// exactly MaxZipEntries
	files := []zfile{{name: "export.data", data: data}, {name: "files/d__a", data: []byte("x")}}
	for i := len(files); i < MaxZipEntries; i++ {
		files = append(files, zfile{name: "pad/" + strings.Repeat("p", i%5) + string(rune('a'+i%26)) + itoaT(i%100), method: zip.Store})
	}
	if _, err := Parse(Format1PUX, zipOf(t, files...), opts("")); err != nil {
		t.Fatal("entries at the limit", err)
	}
	// export.data above its limit
	_, err = Parse(Format1PUX, zipOf(t, zfile{name: "export.data", data: make([]byte, MaxExportData+1)}), opts(""))
	wantErr(t, err, ErrTooLarge)
	// the bytes read are counted
	raw := zipOf(t, zfile{name: "f", data: []byte("0123456789")})
	zr, _ := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	a := &onepux{files: map[string]*zip.File{"f": zr.File[0]}}
	if _, err := a.open("f", 100); err != nil || a.read != 10 {
		t.Fatal("read count", a.read)
	}
}

// withMethodAt sets the compression method of the entry name in a stored archive.
func withMethodAt(z []byte, name string, m uint16) []byte {
	z = bytes.Clone(z)
	for _, sig := range [][]byte{[]byte("PK\x03\x04"), []byte("PK\x01\x02")} {
		for off := 0; ; {
			i := bytes.Index(z[off:], sig)
			if i < 0 {
				break
			}
			i += off
			nameAt, methodAt := i+30, i+8
			if sig[2] == 1 {
				nameAt, methodAt = i+46, i+10
			}
			if bytes.HasPrefix(z[nameAt:], []byte(name)) {
				z[methodAt], z[methodAt+1] = byte(m), byte(m>>8)
			}
			off = i + 4
		}
	}
	return z
}

func TestBitwardenGuards(t *testing.T) {
	enc := func(f map[string]any) []byte {
		f["encrypted"], f["passwordProtected"], f["salt"] = true, true, "s"
		if _, ok := f["encKeyValidation_DO_NOT_EDIT"]; !ok {
			f["encKeyValidation_DO_NOT_EDIT"] = "2.AAAA|AAAA|AAAA"
		}
		b, _ := json.Marshal(f)
		return b
	}
	o := opts("pw")
	o.KDF.PBKDF2 = crypto.MaxPBKDF2Iterations - 1
	var need *NeedKDF
	_, err := Parse(FormatBitwarden, enc(map[string]any{"kdfIterations": crypto.MaxPBKDF2Iterations}), o)
	if !errors.As(err, &need) {
		t.Fatal("pbkdf2 at the hard limit", err)
	}
	o.KDF.PBKDF2 = 5
	_, err = Parse(FormatBitwarden, enc(map[string]any{"kdfIterations": 5}), o)
	wantErr(t, err, ErrPassword) // the derivation ran
	cases := []struct {
		name string
		f    map[string]any
		want error
	}{
		{"argon memory that wraps", map[string]any{"kdfType": 1, "kdfMemory": uint64(1) << 54, "kdfIterations": 1, "kdfParallelism": 1}, ErrKDFLimit},
		{"argon iterations that wrap", map[string]any{"kdfType": 1, "kdfMemory": 1, "kdfIterations": uint64(1)<<32 + 1, "kdfParallelism": 1}, ErrKDFLimit},
		{"argon lanes that wrap", map[string]any{"kdfType": 1, "kdfMemory": 1, "kdfIterations": 1, "kdfParallelism": uint64(1)<<32 + 1}, ErrKDFLimit},
		{"kdf type with a valid string", map[string]any{"kdfType": 7}, ErrUnsupported},
		{"encstring of one part", map[string]any{"kdfIterations": 1, "encKeyValidation_DO_NOT_EDIT": "2.AAAA"}, ErrFormat},
		{"encstring of two parts", map[string]any{"kdfIterations": 1, "encKeyValidation_DO_NOT_EDIT": "2.AAAA|AAAA"}, ErrFormat},
		{"encstring of four parts", map[string]any{"kdfIterations": 1, "encKeyValidation_DO_NOT_EDIT": "2.AAAA|AAAA|AAAA|AAAA"}, ErrFormat},
	}
	for _, c := range cases {
		_, err := Parse(FormatBitwarden, enc(c.f), opts("pw"))
		if !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	// costs at the hard limits ask for confirmation; costs at the allowed limits run
	for _, f := range []map[string]any{
		{"kdfType": 1, "kdfMemory": 2048, "kdfIterations": 1, "kdfParallelism": 1},
		{"kdfType": 1, "kdfMemory": 1, "kdfIterations": crypto.MaxArgon2Iterations, "kdfParallelism": 1},
		{"kdfType": 1, "kdfMemory": 1, "kdfIterations": 1, "kdfParallelism": crypto.MaxArgon2Parallelism},
	} {
		if _, err := Parse(FormatBitwarden, enc(f), opts("pw")); !errors.As(err, &need) {
			t.Fatalf("%v: %v", f, err)
		}
	}
	o = opts("pw")
	o.KDF.ArgonMemory, o.KDF.ArgonParallelism = 1024, 2
	_, err = Parse(FormatBitwarden, enc(map[string]any{"kdfType": 1, "kdfMemory": 1, "kdfIterations": 1, "kdfParallelism": 2}), o)
	wantErr(t, err, ErrPassword) // the derivation ran
	if !bytes.Equal(decodeB64("+/8="), []byte{0xfb, 0xff}) {
		t.Fatal("standard alphabet")
	}
}

func TestKDBXArgonWrap(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg=="})
	cases := []func(s *kdbxSpec){
		func(s *kdbxSpec) { s.argonM = (uint64(1)<<32 + 64) << 10 },
		func(s *kdbxSpec) { s.argonI = uint64(1)<<32 + 1 },
	}
	for i, edit := range cases {
		s := defaultSpec()
		s.xml = doc
		edit(s)
		_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		if !errors.Is(err, ErrKDFLimit) {
			t.Fatalf("case %d: %v", i, err)
		}
	}
}
