package importer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

const recycleUUID = "cmVjeWNsZWJpbnV1aWQxMg=="

func keeAgentDoc(attachment, location string, confirm bool) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?><EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey>` +
		`<AddAtDatabaseOpen>true</AddAtDatabaseOpen><UseConfirmConstraintWhenAdding>` + boolText(confirm) +
		`</UseConfirmConstraintWhenAdding><UseLifetimeConstraintWhenAdding>true</UseLifetimeConstraintWhenAdding>` +
		`<UseDestinationConstraintWhenAdding>true</UseDestinationConstraintWhenAdding><Location><SelectedType>` +
		location + `</SelectedType><AttachmentName>` + attachment + `</AttachmentName></Location></EntrySettings>`)
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// utf16LE encodes s as UTF-16 little endian with a byte order mark (as KeePassXC writes KeeAgent settings).
func utf16LE(s string) []byte {
	out := []byte{0xff, 0xfe}
	for _, r := range s {
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

type kdbxFixture struct {
	spec    *kdbxSpec
	edKey   *crypto.SSHKey
	pkPEM   string
	pkDER   []byte
	ppkText string
}

func richFixture(t *testing.T) *kdbxFixture {
	t.Helper()
	ed, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	pk, err := crypto.GenerateSSHKey(crypto.SSHKindECDSA)
	noErr(t, err)
	der := pk.PKCS8()
	pkPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	ppk, err := crypto.MarshalPPK(ed, "putty comment", []byte("kp"), 3,
		&crypto.Argon2Params{Variant: crypto.Argon2id, Memory: 64, Iterations: 1, Parallelism: 1, Salt: []byte("12345678")})
	noErr(t, err)
	root := kgroup{name: "Database", uuid: "cm9vdA==", entries: []kentry{
		{strs: [][3]string{{"Title", "GitHub"}, {"UserName", "alice"}, {"Password", "s3cret", "p"},
			{"URL", "https://github.com"}, {"Notes", "first line"}, {"Recovery", "rc-1", "p"}, {"Plain", "visible"},
			{"otp", "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8"}},
			tags: "work;dev", history: []kentry{{strs: [][3]string{{"Title", "GitHub"}, {"Password", "old", "p"}}}}},
		{strs: [][3]string{{"Title", "Note only"}, {"Notes", "just text"}}},
		{strs: [][3]string{{"Title", "TimeOtp"}, {"TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP", "p"},
			{"TimeOtp-Length", "7"}, {"TimeOtp-Period", "60"}, {"TimeOtp-Algorithm", "HMAC-SHA-256"},
			{"TimeOtp-Secret-Hex", "00"}}},
		{strs: [][3]string{{"Title", "KeeTray"}, {"TOTP Seed", "JBSWY3DPEHPK3PXP", "p"}, {"TOTP Settings", "30;6"}}},
		{strs: [][3]string{{"Title", "Attachment"}, {"UserName", "bob"}}, bins: [][2]string{{"file.txt", "0"}, {"missing", "99"}}},
		{strs: [][3]string{{"Title", "SSH"}, {"UserName", "git"}, {"URL", "ssh://example.org"}},
			bins: [][2]string{{"KeeAgent.settings", "1"}, {"id_ed25519", "2"}}},
		{strs: [][3]string{{"Title", "PPK"}, {"Password", "kp", "p"}},
			bins: [][2]string{{"KeeAgent.settings", "3"}, {"key.ppk", "4"}}},
		{strs: [][3]string{{"Title", "Passkey"}, {"KPEX_PASSKEY_PRIVATE_KEY_PEM", pkPEM, "p"},
			{"KPEX_PASSKEY_CREDENTIAL_ID", "AQID"}, {"KPEX_PASSKEY_RELYING_PARTY", "example.org"},
			{"KPEX_PASSKEY_USERNAME", "alice"}, {"KPEX_PASSKEY_USER_HANDLE", "BAUG"}}},
		{strs: [][3]string{{"Title", ""}}},
	}, groups: []kgroup{
		{name: "Sub", uuid: "c3Vi", groups: []kgroup{{name: "Deeper", uuid: "ZGVlcA==", entries: []kentry{
			{strs: [][3]string{{"Title", "Nested"}, {"Password", "n", "p"}}}}}}},
		{name: "Recycle Bin", uuid: recycleUUID, entries: []kentry{{strs: [][3]string{{"Title", "Deleted"}}}}},
	}}
	s := defaultSpec()
	s.xml = kdbxXML("<Generator>test</Generator><RecycleBinUUID>"+recycleUUID+"</RecycleBinUUID>", root)
	s.binaries = [][]byte{[]byte("attachment data"), utf16LE(string(keeAgentDoc("id_ed25519", "attachment", true))),
		[]byte(ed.MarshalOpenSSH("c", nil)), keeAgentDoc("key.ppk", "attachment", false), []byte(ppk)}
	return &kdbxFixture{spec: s, edKey: ed, pkPEM: pkPEM, pkDER: der, ppkText: ppk}
}

func TestKDBX4Mapping(t *testing.T) {
	fx := richFixture(t)
	r := mustParse(t, FormatAuto, fx.spec.write(t), opts("pw"))
	golden(t, "kdbx4", dump(r), goldenKDBX4)
	gh := byTitle(t, r, "GitHub").Plain
	if gh.Type != items.TypeLogin || field(gh, items.KindUsername) != "alice" || field(gh, items.KindPassword) != "s3cret" {
		t.Fatalf("login fields: %+v", gh.Fields)
	}
	if gh.URLs[0] != "https://github.com" || gh.Notes != "first line" {
		t.Fatal("url or notes")
	}
	if field(gh, items.KindHidden, "Recovery") != "rc-1" || field(gh, items.KindText, "Plain") != "visible" {
		t.Fatal("custom fields")
	}
	if gh.TOTP == nil || gh.TOTP.Digits != 8 || gh.TOTP.Issuer != "GitHub" || gh.TOTP.Account != "alice" {
		t.Fatalf("totp %+v", gh.TOTP)
	}
	if strings.Join(gh.Tags, ",") != "work,dev" {
		t.Fatalf("tags %v", gh.Tags)
	}
	if byTitle(t, r, "Note only").Plain.Type != items.TypeNote {
		t.Fatal("note type")
	}
	to := byTitle(t, r, "TimeOtp").Plain
	if to.TOTP == nil || to.TOTP.Digits != 7 || to.TOTP.Period != 60 || to.TOTP.Algorithm != items.TOTPSHA256 {
		t.Fatalf("timeotp %+v", to.TOTP)
	}
	if kt := byTitle(t, r, "KeeTray").Plain; kt.TOTP == nil || kt.TOTP.Period != 0 {
		t.Fatal("keetray")
	}
	at := byTitle(t, r, "Attachment")
	if len(at.Attachments) != 1 || string(at.Attachments[0].Data) != "attachment data" || at.Attachments[0].MediaType != "text/plain" {
		t.Fatal("attachment")
	}
	ssh := byTitle(t, r, "SSH").Plain
	if ssh.Type != items.TypeSSHKey || ssh.SSH == nil || !ssh.SSH.Confirm {
		t.Fatalf("ssh item %+v", ssh.SSH)
	}
	if _, err := ssh.SSHKey(); err != nil {
		t.Fatal("ssh key loads", err)
	}
	if field(ssh, items.KindText, "UserName") != "git" || field(ssh, items.KindText, labelURL) != "ssh://example.org" {
		t.Fatal("ssh extra fields")
	}
	for _, h := range []string{HintLoad, HintLifetime, HintDestination} {
		if !hasNote(r.Hints, "SSH", h) {
			t.Fatalf("hint %s missing", h)
		}
	}
	pp := byTitle(t, r, "PPK").Plain
	k, err := pp.SSHKey()
	if err != nil || !bytes.Equal(k.Key.PublicBlob(), fx.edKey.PublicBlob()) || pp.SSH != nil {
		t.Fatal("ppk converted", err)
	}
	if field(pp, items.KindPassphrase) != "" || field(pp, items.KindText, "Comment") != "putty comment" {
		t.Fatal("ppk fields")
	}
	pk := byTitle(t, r, "Passkey").Plain
	if pk.Passkey == nil || pk.Passkey.RPID != "example.org" || !bytes.Equal(pk.Passkey.PrivateKey, fx.pkDER) {
		t.Fatal("passkey")
	}
	if !bytes.Equal(pk.Passkey.CredentialID, []byte{1, 2, 3}) || !bytes.Equal(pk.Passkey.UserHandle, []byte{4, 5, 6}) {
		t.Fatal("passkey ids")
	}
	nested := byTitle(t, r, "Nested").Plain
	if strings.Join(nested.Tags, ",") != "Sub/Deeper" {
		t.Fatalf("group path %v", nested.Tags)
	}
	if !hasNote(r.Skips, "Deleted", SkipTrash) || !hasNote(r.Skips, "", SkipEmpty) {
		t.Fatalf("skips %+v", r.Skips)
	}
	if len(r.Items) != 9 {
		t.Fatalf("%d items", len(r.Items))
	}
}

func TestKDBXVariants(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "One"},
		{"Password", "p1", "p"}}}}})
	cases := map[string]func(s *kdbxSpec){
		"aes cipher, argon2d":   func(s *kdbxSpec) { s.cipher, s.kdf = crypto.KDBXCipherAES256, kdbxArgon2d },
		"aes-kdf, uncompressed": func(s *kdbxSpec) { s.kdf, s.rounds, s.compress = kdbxAESKDF, 10, false },
		"salsa20 stream":        func(s *kdbxSpec) { s.stream = crypto.KDBXStreamSalsa20 },
		"kdbx 3.1":              func(s *kdbxSpec) { s.major, s.cipher, s.rounds = 3, crypto.KDBXCipherAES256, 5 },
		"kdbx 3.1 uncompressed": func(s *kdbxSpec) { s.major, s.cipher, s.rounds, s.compress = 3, crypto.KDBXCipherAES256, 5, false },
	}
	for name, edit := range cases {
		s := defaultSpec()
		s.xml = doc
		edit(s)
		r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
		if field(byTitle(t, r, "One").Plain, items.KindPassword) != "p1" {
			t.Fatal(name)
		}
	}
}

func TestKDBX3Binaries(t *testing.T) {
	meta := "<HeaderHash>{{HEADERHASH}}</HeaderHash><Binaries><Binary ID=\"0\" Compressed=\"True\">" +
		base64.StdEncoding.EncodeToString(gz(t, []byte("zipped"))) + "</Binary><Binary ID=\"1\">" +
		base64.StdEncoding.EncodeToString([]byte("plain")) + "</Binary></Binaries>"
	s := defaultSpec()
	s.major, s.cipher, s.rounds, s.stream = 3, crypto.KDBXCipherAES256, 3, crypto.KDBXStreamSalsa20
	s.xml = kdbxXML(meta, kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "B"}},
		bins: [][2]string{{"a.bin", "0"}, {"b.bin", "1"}}}}})
	r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
	b := byTitle(t, r, "B")
	golden(t, "kdbx3", dump(r), goldenKDBX3)
	if len(b.Attachments) != 2 || string(b.Attachments[0].Data) != "zipped" || string(b.Attachments[1].Data) != "plain" {
		t.Fatal("kdbx3 binaries")
	}
	bad := func(meta string) error {
		s.xml = kdbxXML(meta, kgroup{name: "R", uuid: "cg=="})
		_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		return err
	}
	wantErr(t, bad("<HeaderHash>AAAA</HeaderHash>"), ErrFormat)
	wantErr(t, bad("<HeaderHash>!</HeaderHash>"), ErrFormat)
	wantErr(t, bad(`<Binaries><Binary ID="0">!</Binary></Binaries>`), ErrFormat)
	wantErr(t, bad(`<Binaries><Binary ID="0" Compressed="True">AAAA</Binary></Binaries>`), ErrFormat)
	if bad("") != nil {
		t.Fatal("no header hash is fine")
	}
	many := "<Binaries>" + strings.Repeat(`<Binary ID="x"></Binary>`, MaxKDBXBinaries+1) + "</Binaries>"
	wantErr(t, bad(many), ErrTooLarge)
}

func TestKDBXKeys(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "K"},
		{"UserName", "u"}}}}})
	raw32 := bytes.Repeat([]byte{9}, 32)
	data := bytes.Repeat([]byte{0xab}, 32)
	sum := sha256.Sum256(data)
	xmlV2 := `<?xml version="1.0" encoding="utf-8"?><KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="` +
		hex.EncodeToString(sum[:4]) + `">` + strings.ToUpper(hex.EncodeToString(data[:16])) + "\n " +
		hex.EncodeToString(data[16:]) + `</Data></Key></KeyFile>`
	xmlV1 := `<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>` + base64.StdEncoding.EncodeToString(data) +
		`</Data></Key></KeyFile>`
	for name, kf := range map[string][]byte{"raw": raw32, "hex": []byte(hex.EncodeToString(raw32)),
		"hashed": []byte("some file"), "xml2": []byte(xmlV2), "xml1": []byte(xmlV1),
		"not keyfile xml": []byte("<KeyFile><broken"), "other root": []byte("<KeyFileX/><KeyFile/>"),
		"bad hex": []byte(strings.Repeat("zz", 32))} {
		s := defaultSpec()
		s.xml, s.keyFile, s.password, s.usePassword = doc, kf, "", false
		o := &Options{KeyFile: kf, KDF: DefaultKDFLimits}
		if _, err := Parse(FormatKDBX, s.write(t), o); err != nil {
			t.Fatal(name, err)
		}
		s.usePassword, s.password = true, "pw"
		o.UsePassword, o.Password = true, []byte("pw")
		if _, err := Parse(FormatKDBX, s.write(t), o); err != nil {
			t.Fatal(name, "with password", err)
		}
	}
	badKey := map[string]string{
		"xml2 hash":     strings.Replace(xmlV2, `Hash="`, `Hash="0`, 1),
		"xml2 hex":      strings.Split(xmlV2, "</Data>")[0] + "zz</Data></Key></KeyFile>",
		"xml1 base64":   strings.Replace(xmlV1, "<Data>", "<Data>!", 1),
		"xml1 length":   `<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>`,
		"xml version":   `<KeyFile><Meta><Version>3.0</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>`,
		"xml protected": `<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data Protected="True">AAAA</Data></Key></KeyFile>`,
	}
	for name, kf := range badKey {
		s := defaultSpec()
		s.xml = doc
		_, err := Parse(FormatKDBX, s.write(t), &Options{KeyFile: []byte(kf), KDF: DefaultKDFLimits})
		if err == nil {
			t.Fatal(name, "accepted")
		}
	}
	_, err := Parse(FormatKDBX, defaultSpec().write(t), &Options{KeyFile: make([]byte, MaxKeyFile+1)})
	wantErr(t, err, ErrTooLarge)
}

func TestKDBXPasswords(t *testing.T) {
	s := defaultSpec()
	s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg=="})
	f := s.write(t)
	_, err := Parse(FormatKDBX, f, opts("wrong"))
	wantErr(t, err, ErrPassword)
	_, err = Parse(FormatKDBX, f, &Options{KDF: DefaultKDFLimits})
	wantErr(t, err, ErrNeedPassword)
	s.major, s.cipher, s.rounds = 3, crypto.KDBXCipherAES256, 2
	f = s.write(t)
	_, err = Parse(FormatKDBX, f, opts("wrong"))
	wantErr(t, err, ErrPassword)
	// a KDBX 3.1 payload whose padding is valid but whose start bytes differ
	s.edit = func(stage string, b []byte) []byte {
		if stage == "plain" {
			b[0] ^= 1
		}
		return b
	}
	_, err = Parse(FormatKDBX, s.write(t), opts("pw"))
	wantErr(t, err, ErrPassword)
}

func TestKDBXKDFLimits(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg=="})
	cases := []struct {
		name string
		edit func(s *kdbxSpec)
		want any
	}{
		{"argon memory", func(s *kdbxSpec) { s.argonM = (DefaultKDFLimits.ArgonMemory + 1) << 10 }, &NeedKDF{}},
		{"argon iterations", func(s *kdbxSpec) { s.argonI = DefaultKDFLimits.ArgonIterations + 1 }, &NeedKDF{}},
		{"argon lanes", func(s *kdbxSpec) { s.argonP, s.argonM = 17, 1<<20 }, &NeedKDF{}},
		{"aes rounds", func(s *kdbxSpec) { s.kdf, s.rounds = kdbxAESKDF, DefaultKDFLimits.AESRounds+1 }, &NeedKDF{}},
		{"aes hard", func(s *kdbxSpec) { s.kdf, s.rounds = kdbxAESKDF, crypto.MaxAESKDFRounds+1 }, ErrKDFLimit},
		{"argon hard memory", func(s *kdbxSpec) { s.argonM = (crypto.MaxArgon2Memory + 1) << 10 }, ErrKDFLimit},
		{"argon hard iterations", func(s *kdbxSpec) { s.argonI = crypto.MaxArgon2Iterations + 1 }, ErrKDFLimit},
		{"argon hard lanes", func(s *kdbxSpec) { s.argonP = crypto.MaxArgon2Parallelism + 1 }, ErrKDFLimit},
		{"argon zero iterations", func(s *kdbxSpec) { s.argonI = 0 }, ErrFormat},
		{"argon version", func(s *kdbxSpec) { s.argonV = 0x10 }, ErrUnsupported},
		{"argon memory unit", func(s *kdbxSpec) { s.argonM = 64<<10 + 1 }, ErrFormat},
	}
	for _, c := range cases {
		s := defaultSpec()
		s.xml = doc
		c.edit(s)
		_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		if _, ok := c.want.(*NeedKDF); ok {
			var need *NeedKDF
			if !asNeed(err, &need) {
				t.Fatalf("%s: %v", c.name, err)
			}
			continue
		}
		wantErr(t, err, c.want.(error))
	}
	// a confirmed cost runs
	s := defaultSpec()
	s.xml, s.argonI = doc, DefaultKDFLimits.ArgonIterations+1
	f := s.write(t)
	_, err := Parse(FormatKDBX, f, opts("pw"))
	var need *NeedKDF
	if !asNeed(err, &need) || need.Cost.Kind != "argon2id" || need.Cost.Iterations != 65 {
		t.Fatal(err)
	}
	o := opts("pw")
	o.KDF = o.KDF.Allow(need.Cost)
	if _, err := Parse(FormatKDBX, f, o); err != nil {
		t.Fatal("allowed", err)
	}
	if !strings.Contains(need.Error(), "argon2id") {
		t.Fatal("message")
	}
	s.kdf, s.rounds = kdbxAESKDF, DefaultKDFLimits.AESRounds+1
	_, err = Parse(FormatKDBX, s.write(t), opts("pw"))
	if !asNeed(err, &need) || need.Cost.Kind != kdfAES {
		t.Fatal(err)
	}
	if got := DefaultKDFLimits.Allow(need.Cost); got.AESRounds != need.Cost.Iterations || got.ArgonIterations != 64 {
		t.Fatal("allow aes")
	}
	if got := DefaultKDFLimits.Allow(KDF{Kind: kdfPBKDF2, Iterations: 5_000_000}); got.PBKDF2 != 5_000_000 {
		t.Fatal("allow pbkdf2")
	}
}

func asNeed(err error, need **NeedKDF) bool {
	n, ok := err.(*NeedKDF)
	*need = n
	return ok
}

// TestKDBXMalformed corrupts every stage of a valid file.
func TestKDBXMalformed(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "x"}}}}})
	at := func(stage string, f func([]byte) []byte) func(*kdbxSpec) {
		return func(s *kdbxSpec) {
			s.edit = func(st string, b []byte) []byte {
				if st == stage {
					return f(b)
				}
				return b
			}
		}
	}
	appendTo := func(stage string, extra []byte) func(*kdbxSpec) {
		return at(stage, func(b []byte) []byte { return append(b, extra...) })
	}
	prepend := func(stage string, extra []byte) func(*kdbxSpec) {
		return at(stage, func(b []byte) []byte { return append(append([]byte{}, extra...), b...) })
	}
	replaceIn := func(stage, old, repl string) func(*kdbxSpec) {
		return at(stage, func(b []byte) []byte { return bytes.Replace(b, []byte(old), []byte(repl), 1) })
	}
	cases := []struct {
		name string
		edit func(*kdbxSpec)
		want error
	}{
		{"short file", at("file", func(b []byte) []byte { return b[:10] }), ErrFormat},
		{"version 5", at("file", func(b []byte) []byte { b[10] = 5; return b }), ErrUnsupported},
		{"version 3.0", func(s *kdbxSpec) {
			s.major, s.cipher, s.rounds = 3, crypto.KDBXCipherAES256, 1
			at("file", func(b []byte) []byte { b[8] = 0; return b })(s)
		}, ErrUnsupported},
		{"truncated header", at("file", func(b []byte) []byte { return b[:40] }), ErrFormat},
		{"duplicate field", appendTo("header", field4(kdbxIV, make([]byte, 12))), ErrFormat},
		{"unknown field", appendTo("header", field4(9, []byte{1})), ErrFormat},
		{"huge field", appendTo("header", []byte{9, 0, 0, 0x20, 0}), ErrTooLarge},
		{"negative size", appendTo("header", []byte{9, 0, 0, 0, 0x80}), ErrFormat},
		{"repeated custom data", appendTo("header", bytes.Repeat(field4(kdbxCustom, nil), 2)), ErrFormat},
		{"twofish", func(s *kdbxSpec) {
			replaceIn("header", string(s.cipher[:]), string(make([]byte, 16)))(s)
		}, ErrUnsupported},
		{"short cipher", prepend("header", field4(kdbxCipher, []byte{1})), ErrFormat},
		{"compression", func(s *kdbxSpec) {
			s.compress = false
			replaceIn("header", "\x03\x04\x00\x00\x00\x00\x00\x00\x00", "\x03\x04\x00\x00\x00\x07\x00\x00\x00")(s)
		}, ErrUnsupported},
		{"short compression", func(s *kdbxSpec) {
			replaceIn("header", "\x03\x04\x00\x00\x00\x01\x00\x00\x00", "\x03\x01\x00\x00\x00\x01")(s)
		}, ErrFormat},
		{"short seed", replaceIn("header", "\x04\x20\x00\x00\x00", "\x04\x1f\x00\x00\x00"), ErrFormat},
		{"header hash", at("file", func(b []byte) []byte {
			i := bytes.Index(b, []byte("\r\n\r\n")) + 4
			b[i] ^= 1
			return b
		}), ErrFormat},
		{"no header hash", at("file", func(b []byte) []byte { return b[:bytes.Index(b, []byte("\r\n\r\n"))+10] }), ErrFormat},
		{"block mac", at("file", func(b []byte) []byte { b[len(b)-40] ^= 1; return b }), ErrFormat},
		{"truncated blocks", at("file", func(b []byte) []byte { return b[:len(b)-10] }), ErrFormat},
		{"vdict version", at("vdict", func(b []byte) []byte { b[1] = 2; return b }), ErrUnsupported},
		{"vdict truncated", at("vdict", func(b []byte) []byte { return b[:len(b)-1] }), ErrFormat},
		{"vdict duplicate", at("vdict", func(b []byte) []byte {
			return append(b[:len(b)-1], vdictBytes(vdEntry{vdBytes, "S", []byte{1}})[2:]...)
		}), ErrFormat},
		{"vdict endless", at("vdict", func(b []byte) []byte {
			var many []byte
			for i := range MaxKDBXFields + 1 {
				many = append(many, vdictBytes(vdEntry{vdUInt32, string(rune('a'+i%26)) + strings.Repeat("x", i), u32le(1)})[2:]...)
				many = many[:len(many)-1]
			}
			return append(b[:2], many...)
		}), ErrTooLarge},
		{"kdf uuid", at("vdict", func(b []byte) []byte { return bytes.Replace(b, kdbxArgon2id[:], make([]byte, 16), 1) }), ErrUnsupported},
		{"kdf uuid type", at("vdict", func(b []byte) []byte {
			return bytes.Replace(b, []byte("\x42\x05\x00\x00\x00$UUID"), []byte("\x05\x05\x00\x00\x00$UUID"), 1)
		}), ErrFormat},
		{"aes-kdf seed", func(s *kdbxSpec) {
			s.kdf, s.rounds = kdbxAESKDF, 1
			at("vdict", func(b []byte) []byte {
				return bytes.Replace(b, []byte("\x01\x00\x00\x00S\x20"), []byte("\x01\x00\x00\x00S\x1f"), 1)[:len(b)-2]
			})(s)
		}, ErrFormat},
		{"inner unknown", prepend("inner", field4(9, nil)), ErrFormat},
		{"inner empty binary", prepend("inner", field4(innerBinary, nil)), ErrFormat},
		{"inner truncated", at("inner", func(b []byte) []byte { return b[:3] }), ErrFormat},
		{"inner stream", func(s *kdbxSpec) { s.stream = 1 }, ErrUnsupported},
		{"inner endless", prepend("inner", bytes.Repeat(field4(innerStreamID, u32le(3)), MaxKDBXBinaries+4)), ErrTooLarge},
		{"gzip", at("plain", func(b []byte) []byte { b[0] = 0; return b }), ErrFormat},
		{"gzip truncated", at("plain", func(b []byte) []byte { return b[:len(b)-12] }), ErrFormat},
		{"decrypt", at("plain", func(b []byte) []byte { return b }), nil},
	}
	for _, c := range cases {
		s := defaultSpec()
		s.xml = doc
		c.edit(s)
		_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		if c.want == nil {
			if err != nil {
				t.Fatal(c.name, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
		wantErr(t, err, c.want)
	}
	_, err := Parse(FormatKDBX, []byte("not a kdbx file"), opts("pw"))
	wantErr(t, err, ErrFormat)
	_, err = Parse(FormatKDBX, append(append([]byte{}, kdbxSignature...), 1, 0), opts("pw"))
	wantErr(t, err, ErrFormat)
}

func TestKDBX3Malformed(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg=="})
	at := func(stage string, f func([]byte) []byte) func(string, []byte) []byte {
		return func(st string, b []byte) []byte {
			if st == stage {
				return f(b)
			}
			return b
		}
	}
	cases := []struct {
		name string
		edit func(string, []byte) []byte
		want error
	}{
		{"unknown field", at("header", func(b []byte) []byte { return append(b, field3(11, nil)...) }), ErrFormat},
		{"no rounds", at("header", func(b []byte) []byte {
			return bytes.Replace(b, []byte{kdbxRounds3, 8, 0}, []byte{kdbxRounds3, 7, 0}, 1)
		}), ErrFormat},
		{"no stream id", at("header", func(b []byte) []byte {
			return bytes.Replace(b, []byte{kdbxStreamID3, 4, 0}, []byte{kdbxStreamID3, 3, 0}, 1)[:len(b)-1]
		}), ErrFormat},
		{"short start bytes", at("header", func(b []byte) []byte {
			return bytes.Replace(b, []byte{kdbxStartBytes3, 32, 0}, []byte{kdbxStartBytes3, 31, 0}, 1)
		}), ErrFormat},
		{"no payload", at("plain", func(b []byte) []byte { return b[:16] }), ErrPassword},
		{"block index", at("plain", func(b []byte) []byte { b[32] = 1; return b }), ErrFormat},
		{"block hash", at("plain", func(b []byte) []byte { b[36] ^= 1; return b }), ErrFormat},
		{"block truncated", at("plain", func(b []byte) []byte { return b[:40] }), ErrFormat},
		{"payload length", at("file", func(b []byte) []byte { return b[:len(b)-1] }), ErrFormat},
	}
	for _, c := range cases {
		s := defaultSpec()
		s.major, s.cipher, s.rounds, s.xml, s.edit = 3, crypto.KDBXCipherAES256, 2, doc, c.edit
		_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		wantErr(t, err, c.want)
	}
}

func TestKDBXXMLLimits(t *testing.T) {
	wrap := func(x string) *kdbxSpec {
		s := defaultSpec()
		s.xml = x
		return s
	}
	deep := strings.Repeat("<a>", MaxNesting+1) + strings.Repeat("</a>", MaxNesting+1)
	group := kgroup{name: "g", uuid: "Zw=="}
	for range MaxGroupDepth + 1 {
		group = kgroup{name: "g", uuid: "Zw==", groups: []kgroup{group}}
	}
	cases := []struct {
		name, xml string
		want      error
	}{
		{"doctype", `<!DOCTYPE x [<!ENTITY a "b">]><KeePassFile/>`, ErrFormat},
		{"entity", `<KeePassFile>&a;</KeePassFile>`, ErrFormat},
		{"two roots", `<KeePassFile/><KeePassFile/>`, ErrFormat},
		{"unclosed", `<KeePassFile>`, ErrFormat},
		{"other root", `<KeyFile/>`, ErrFormat},
		{"deep", deep, ErrTooLarge},
		{"groups", kdbxXML("", group), ErrTooLarge},
		{"protected", `<KeePassFile><Root><Group><Entry><String><Key>a</Key><Value Protected="True">!</Value></String></Entry></Group></Root></KeePassFile>`, ErrFormat},
		{"utf8", "<KeePassFile>\xff</KeePassFile>", ErrFormat},
	}
	for _, c := range cases {
		_, err := Parse(FormatKDBX, wrap(c.xml).write(t), opts("pw"))
		if err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
		wantErr(t, err, c.want)
	}
	// a document with exactly the nesting limit parses (and has no groups)
	ok := "<KeePassFile>" + strings.Repeat("<a>", MaxNesting-1) + strings.Repeat("</a>", MaxNesting-1) + "</KeePassFile>"
	if _, err := Parse(FormatKDBX, wrap(ok).write(t), opts("pw")); err != nil {
		t.Fatal(err)
	}
}

func TestGunzipLimit(t *testing.T) {
	z := gz(t, make([]byte, 1001))
	_, err := gunzip(z, 1000)
	wantErr(t, err, ErrTooLarge)
	if b, err := gunzip(z, 1001); err != nil || len(b) != 1001 {
		t.Fatal(err)
	}
}

func TestKeeAgentCases(t *testing.T) {
	ed, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	key := []byte(ed.MarshalOpenSSH("", nil))
	entry := func(bins ...[2]string) kentry {
		return kentry{strs: [][3]string{{"Title", "E"}, {"UserName", "u"}, {"Password", "pw-of-entry", "p"}}, bins: bins}
	}
	cases := []struct {
		name     string
		settings []byte
		keyData  []byte
		wantType string
		hint     string
		skip     string
	}{
		{"file location", keeAgentDoc("k", "file", false), key, items.TypeLogin, HintKeyFile, ""},
		{"missing key", keeAgentDoc("other", "attachment", false), key, items.TypeLogin, HintKeeAgentNoKey, ""},
		{"not allowed", bytes.Replace(keeAgentDoc("k", "attachment", false), []byte("<AllowUseOfSshKey>true"), []byte("<AllowUseOfSshKey>false"), 1), key, items.TypeLogin, "", ""},
		{"broken settings", []byte("<EntrySettings>"), key, items.TypeLogin, "", ""},
		{"huge settings", make([]byte, maxKeeAgentSettings+1), key, items.TypeLogin, "", ""},
		{"utf-16 be", append([]byte{0xfe, 0xff}, utf16BE(string(keeAgentDoc("k", "attachment", false)))...), key, items.TypeSSHKey, HintLoad, ""},
		{"utf-8 bom", append([]byte{0xef, 0xbb, 0xbf}, keeAgentDoc("k", "attachment", false)...), key, items.TypeSSHKey, HintLoad, ""},
		{"bad ppk", keeAgentDoc("k", "attachment", false), []byte(ppkPrefix + "3: junk"), items.TypeLogin, "", SkipSSHKey},
	}
	for _, c := range cases {
		s := defaultSpec()
		s.binaries = [][]byte{c.settings, c.keyData}
		s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{entry([2]string{keeAgentSettings, "0"}, [2]string{"k", "1"})}})
		r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
		e := byTitle(t, r, "E").Plain
		if e.Type != c.wantType {
			t.Fatalf("%s: type %s", c.name, e.Type)
		}
		if c.hint != "" {
			if !hasNote(r.Hints, "E", c.hint) {
				t.Fatalf("%s: hints %+v", c.name, r.Hints)
			}
		}
		if c.skip != "" {
			if !hasNote(r.Skips, "E", c.skip) {
				t.Fatalf("%s: skips %+v", c.name, r.Skips)
			}
		}
		if e.Type == items.TypeSSHKey {
			if field(e, items.KindPassphrase) != "pw-of-entry" {
				t.Fatal("passphrase")
			}
		}
	}
}

func utf16BE(s string) []byte {
	var out []byte
	for _, r := range s {
		out = append(out, byte(r>>8), byte(r))
	}
	return out
}

func TestKDBXTOTPFields(t *testing.T) {
	cases := []struct {
		strs   [][3]string
		digits uint64
		ok     bool
	}{
		{[][3]string{{"TimeOtp-Secret", "12345678901234567890"}}, 0, true},
		{[][3]string{{"TimeOtp-Secret-Hex", "3132 3334"}}, 0, true},
		{[][3]string{{"TimeOtp-Secret-Base64", "MTIzNA=="}, {"TimeOtp-Length", "8"}}, 8, true},
		{[][3]string{{"TimeOtp-Secret-Base32", "!!"}}, 0, false},
		{[][3]string{{"TimeOtp-Secret-Hex", "zz"}}, 0, false},
		{[][3]string{{"TimeOtp-Secret", "x"}, {"TimeOtp-Length", "9"}}, 0, false},
		{[][3]string{{"TimeOtp-Secret", "x"}, {"TimeOtp-Period", "0"}}, 0, false},
		{[][3]string{{"TimeOtp-Secret", "x"}, {"TimeOtp-Algorithm", "MD5"}}, 0, false},
		{[][3]string{{"TimeOtp-Secret", strings.Repeat("x", items.MaxTOTPSecret+1)}}, 0, false},
		{[][3]string{{"TOTP Seed", "!!"}}, 0, false},
		{[][3]string{{"TOTP Seed", "JBSWY3DP"}, {"TOTP Settings", "x;6"}}, 0, false},
		{[][3]string{{"TOTP Seed", "JBSWY3DP"}, {"TOTP Settings", "30;S"}}, 0, false},
		{[][3]string{{"TOTP Seed", "JBSWY3DP"}}, 0, true},
		{[][3]string{{"TOTP Seed", "JBSWY3DP"}, {"TOTP Settings", "30;8;x"}}, 8, true}, // a third part is ignored
		{[][3]string{{"otp", "otpauth://hotp/x?secret=JBSWY3DP"}}, 0, false},
	}
	for i, c := range cases {
		s := defaultSpec()
		strs := append([][3]string{{"Title", "T"}, {"UserName", "u"}}, c.strs...)
		s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: strs}}})
		r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
		p := byTitle(t, r, "T").Plain
		if (p.TOTP != nil) != c.ok {
			t.Fatalf("case %d: totp %+v skips %+v", i, p.TOTP, r.Skips)
		}
		if c.ok {
			if p.TOTP.Digits != c.digits {
				t.Fatalf("case %d: digits", i)
			}
			continue
		}
		if !hasNote(r.Skips, "T", SkipTOTP) {
			t.Fatalf("case %d: no report", i)
		}
	}
}

func TestKDBXPasskeyCases(t *testing.T) {
	cases := []struct {
		strs [][3]string
		skip string
	}{
		{[][3]string{{"KPEX_PASSKEY_CREDENTIAL_ID", "AQID"}}, SkipPasskeyNoKey},
		{[][3]string{{"KPEX_PASSKEY_PRIVATE_KEY_PEM", "not pem"}, {"KPEX_PASSKEY_CREDENTIAL_ID", "AQID"}}, SkipPasskeyNoKey},
		{[][3]string{{"KPEX_PASSKEY_PRIVATE_KEY_PEM", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
			{"KPEX_PASSKEY_CREDENTIAL_ID", "AQID"}, {"KPEX_PASSKEY_RELYING_PARTY", "x"}, {"KPEX_PASSKEY_USER_HANDLE", "AQ"}}, SkipPasskey},
	}
	for i, c := range cases {
		s := defaultSpec()
		s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: append([][3]string{{"Title", "P"}, {"UserName", "u"}}, c.strs...)}}})
		r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
		if byTitle(t, r, "P").Plain.Passkey != nil || !hasNote(r.Skips, "P", c.skip) {
			t.Fatalf("case %d: %+v", i, r.Skips)
		}
	}
}

// TestRule_PA_4_KeePassXCFlag: a KeePassXC passkey is device-bound unless its BE flag is 1, and the flags do not stay
// behind as fields.
func TestRule_PA_4_KeePassXCFlag(t *testing.T) {
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: passkeyFixture(t)}))
	for _, c := range []struct {
		flags [][3]string
		bound bool
	}{
		{nil, true},
		{[][3]string{{"KPEX_PASSKEY_FLAG_BE", "0"}, {"KPEX_PASSKEY_FLAG_BS", "0"}}, true},
		{[][3]string{{"KPEX_PASSKEY_FLAG_BE", "1"}, {"KPEX_PASSKEY_FLAG_BS", "1"}}, false},
	} {
		strs := append([][3]string{{"Title", "P"}, {"KPEX_PASSKEY_PRIVATE_KEY_PEM", keyPEM}, {"KPEX_PASSKEY_CREDENTIAL_ID", "AQID"},
			{"KPEX_PASSKEY_RELYING_PARTY", "example.org"}, {"KPEX_PASSKEY_USER_HANDLE", "AQ"}}, c.flags...)
		s := defaultSpec()
		s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: strs}}})
		p := byTitle(t, mustParse(t, FormatKDBX, s.write(t), opts("pw")), "P").Plain
		if p.Passkey == nil || p.Passkey.DeviceBound != c.bound || len(p.Fields) != 0 {
			t.Fatalf("flags %v: passkey %v, fields %d", c.flags, p.Passkey != nil, len(p.Fields))
		}
	}
}

func TestKDBXAttachmentLimits(t *testing.T) {
	var bins [][2]string
	var data [][]byte
	for i := range items.MaxAttachments + 1 {
		bins = append(bins, [2]string{"f" + strings.Repeat("x", i), itoaT(i)})
		data = append(data, []byte{byte(i)})
	}
	bins = append(bins, [2]string{"", "0"})
	s := defaultSpec()
	s.binaries = data
	s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "A"}}, bins: bins}}})
	r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
	if len(byTitle(t, r, "A").Attachments) != items.MaxAttachments || !hasNote(r.Skips, "A", SkipAttachment) {
		t.Fatal("attachment count")
	}
	res := &Result{}
	b := newBuilder(items.TypeTOTP)
	addAttachment(res, b, "x", nil)
	b = newBuilder(items.TypeNote)
	addAttachment(res, b, "big", make([]byte, MaxAttachment+1))
	res.attBytes = MaxAttachmentTotal
	addAttachment(res, b, "over total", []byte{1})
	if len(b.atts) != 0 || len(res.Skips) != 3 {
		t.Fatal("limits")
	}
	res.attBytes = MaxAttachmentTotal - 1
	addAttachment(res, b, "exactly", []byte{1})
	if len(b.atts) != 1 {
		t.Fatal("exact total")
	}
}

func itoaT(i int) string {
	return strings.TrimLeft(string([]byte{byte('0' + i/10), byte('0' + i%10)}), "0") + map[bool]string{true: "0", false: ""}[i == 0]
}

// setField rewrites the header fields (TLV with 4-byte sizes for KDBX 4, 2-byte for KDBX 3): v nil removes the
// field.
func setField(b []byte, major int, id byte, v []byte) []byte {
	var out []byte
	for len(b) > 0 {
		fid := b[0]
		var n, hl int
		if major == 4 {
			n, hl = int(binary.LittleEndian.Uint32(b[1:5])), 5
		} else {
			n, hl = int(binary.LittleEndian.Uint16(b[1:3])), 3
		}
		cur := b[:hl+n]
		b = b[hl+n:]
		if fid != id {
			out = append(out, cur...)
			continue
		}
		if v == nil {
			continue
		}
		if major == 4 {
			out = append(out, field4(id, v)...)
		} else {
			out = append(out, field3(id, v)...)
		}
	}
	return out
}

func TestKDBXHeaderFields(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg=="})
	salt := bytes.Repeat([]byte{0x33}, 32)
	cases := []struct {
		name string
		edit func(s *kdbxSpec)
		want error
	}{
		{"no cipher", func(s *kdbxSpec) {
			s.edit = func(st string, b []byte) []byte {
				if st == "header" {
					return setField(b, 4, kdbxCipher, nil)
				}
				return b
			}
		}, ErrFormat},
		{"chacha iv", func(s *kdbxSpec) {
			s.edit = func(st string, b []byte) []byte {
				if st == "header" {
					return setField(b, 4, kdbxIV, make([]byte, 11))
				}
				return b
			}
		}, ErrFormat},
		{"aes-kdf seed", func(s *kdbxSpec) {
			s.kdf, s.rounds = kdbxAESKDF, 1
			s.edit = func(st string, b []byte) []byte {
				if st == "vdict" {
					return vdictBytes(vdEntry{vdBytes, "$UUID", kdbxAESKDF[:]}, vdEntry{vdUInt64, "R", u64le(1)},
						vdEntry{vdBytes, "S", salt[:31]})
				}
				return b
			}
		}, ErrFormat},
		{"argon secret", func(s *kdbxSpec) {
			s.edit = func(st string, b []byte) []byte {
				if st == "vdict" {
					return append(b[:len(b)-1], vdictBytes(vdEntry{vdBytes, "K", make([]byte, crypto.MaxArgon2Input+1)})[2:]...)
				}
				return b
			}
		}, ErrKDFLimit},
		{"vdict value", func(s *kdbxSpec) {
			s.edit = func(st string, b []byte) []byte {
				if st == "vdict" {
					return b[:len(b)-3]
				}
				return b
			}
		}, ErrFormat},
	}
	v3 := func(id byte, v []byte) func(s *kdbxSpec) {
		return func(s *kdbxSpec) {
			s.major, s.cipher, s.rounds = 3, crypto.KDBXCipherAES256, 2
			s.edit = func(st string, b []byte) []byte {
				if st == "header" {
					return setField(b, 3, id, v)
				}
				return b
			}
		}
	}
	cases = append(cases, []struct {
		name string
		edit func(s *kdbxSpec)
		want error
	}{
		{"v3 rounds", v3(kdbxRounds3, make([]byte, 7)), ErrFormat},
		{"v3 iv", v3(kdbxIV, make([]byte, 8)), ErrFormat},
		{"v3 compression", v3(kdbxCompression, u32le(1)), ErrFormat},
		{"v3 start bytes", v3(kdbxStartBytes3, make([]byte, 31)), ErrFormat},
		{"v3 seed", v3(kdbxMasterSeed, make([]byte, 31)), ErrFormat},
	}...)
	for _, c := range cases {
		s := defaultSpec()
		s.xml = doc
		c.edit(s)
		if c.name == "v3 compression" {
			s.compress = false
		}
		_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		if err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
		wantErr(t, err, c.want)
	}
	s := defaultSpec()
	s.major, s.cipher, s.rounds, s.xml = 3, crypto.KDBXCipherAES256, DefaultKDFLimits.AESRounds+1, doc
	var need *NeedKDF
	_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
	if !asNeed(err, &need) {
		t.Fatal(err)
	}
	res := &Result{}
	b := newBuilder(items.TypeNote)
	addAttachment(res, b, "", []byte{1})
	if len(b.atts) != 0 || !hasNote(res.Skips, "", SkipAttachment) {
		t.Fatal("empty name")
	}
}
