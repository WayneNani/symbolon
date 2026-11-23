package importer

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

func TestDetect(t *testing.T) {
	cases := map[string]string{
		string(kdbxSignature) + "xx":             FormatKDBX,
		"PuTTY-User-Key-File-3: ssh-ed25519":     FormatPPK,
		"PK\x03\x04rest":                         Format1PUX,
		"\xef\xbb\xbf {\"exporterRpId\": \"x\"}": FormatCXF,
		` {"encrypted": false}`:                  FormatBitwarden,
		"title,username\n":                       FormatCSV,
		"":                                       FormatCSV,
	}
	for in, want := range cases {
		if got := Detect([]byte(in)); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	_, err := Parse("xml", nil, opts(""))
	wantErr(t, err, ErrUnsupported)
	_, err = Parse(FormatCSV, make([]byte, MaxInput+1), opts(""))
	wantErr(t, err, ErrTooLarge)
}

func TestCSV(t *testing.T) {
	data := "\xef\xbb\xbfName,Login,Password,Website,Notes,TOTP,Folder,Tags,Type,Extra column,guid\n" +
		"GitHub,alice,pw1,\"https://github.com\nhttps://gist.github.com\",note,JBSWY3DPEHPK3PXP,Work/Dev,\"a;b\",login,x,123\n" +
		"Memo,,,,\"multi\nline\",,,,note,,\n" +
		",,,https://example.org,,,,,,,\n" +
		",,,,,,,,,,\n" +
		"Bad OTP,bob,pw,,,notbase32!,,,,,\n"
	r := mustParse(t, FormatAuto, []byte(data), opts(""))
	golden(t, "csv", dump(r), goldenCSV)
	gh := byTitle(t, r, "GitHub").Plain
	if field(gh, items.KindUsername) != "alice" || field(gh, items.KindPassword) != "pw1" || len(gh.URLs) != 2 {
		t.Fatalf("%+v", gh)
	}
	if gh.TOTP == nil || strings.Join(gh.Tags, ",") != "a,b,Work/Dev" || field(gh, items.KindText, "Extra column") != "x" {
		t.Fatalf("totp/tags/extra %v %v", gh.TOTP, gh.Tags)
	}
	if field(gh, items.KindText, "guid") != "" {
		t.Fatal("ignored column imported")
	}
	if m := byTitle(t, r, "Memo").Plain; m.Type != items.TypeNote || m.Notes != "multi\nline" {
		t.Fatal("note row")
	}
	if byTitle(t, r, "example.org").Plain.URLs[0] != "https://example.org" {
		t.Fatal("title from url")
	}
	if !hasNote(r.Skips, "", SkipEmpty) || !hasNote(r.Skips, "Bad OTP", SkipTOTP) {
		t.Fatalf("%+v", r.Skips)
	}
	// explicit mapping
	o := opts("")
	o.Map = map[string]string{"title": "Site", "password": "Secret", "url": "Name"}
	r = mustParse(t, FormatCSV, []byte("Site,Secret,Name\nA,p,https://a.example\n"), o)
	if a := byTitle(t, r, "A").Plain; field(a, items.KindPassword) != "p" || a.URLs[0] != "https://a.example" {
		t.Fatal("mapping")
	}
	for name, c := range map[string]struct {
		data string
		m    map[string]string
		want error
	}{
		"utf8":          {"a\xff,b\n", nil, ErrFormat},
		"no header":     {"", nil, ErrFormat},
		"columns":       {strings.Repeat("c,", MaxColumns) + "c\n", nil, ErrTooLarge},
		"row width":     {"a,b\n1\n", nil, ErrFormat},
		"quote":         {"a,b\n\"x,y\n", nil, ErrFormat},
		"map key":       {"a\n", map[string]string{"color": "a"}, ErrFormat},
		"map column":    {"a\n", map[string]string{"title": "b"}, ErrFormat},
		"exact columns": {strings.Repeat("c,", MaxColumns-1) + "c\n", nil, nil},
	} {
		o := opts("")
		o.Map = c.m
		_, err := Parse(FormatCSV, []byte(c.data), o)
		if c.want == nil {
			noErr(t, err)
			continue
		}
		if err == nil {
			t.Fatal(name, "accepted")
		}
		wantErr(t, err, c.want)
	}
	many := "title\n" + strings.Repeat("x\n", MaxItems+1)
	_, err := Parse(FormatCSV, []byte(many), opts(""))
	wantErr(t, err, ErrTooLarge)
}

func bitwardenDoc(t *testing.T, pk []byte) []byte {
	doc := map[string]any{
		"encrypted": false,
		"folders":   []any{map[string]any{"id": "f1", "name": "Work"}},
		"items": []any{
			map[string]any{"type": 1, "name": "Login", "folderId": "f1", "notes": "n", "collectionIds": []string{"c1"},
				"fields": []any{map[string]any{"name": "Hidden", "value": "h", "type": 1}, map[string]any{"name": "Text", "value": "t", "type": 0}},
				"login": map[string]any{"username": "u", "password": "p", "totp": "otpauth://totp/x?secret=JBSWY3DP",
					"uris": []any{map[string]any{"uri": "https://example.org"}},
					"fido2Credentials": []any{map[string]any{"credentialId": "b64.AQID", "keyValue": base64.RawURLEncoding.EncodeToString(pk),
						"rpId": "example.org", "userHandle": "BAUG", "userName": "u", "counter": "3"},
						map[string]any{"credentialId": "00112233-4455-6677-8899-aabbccddeeff", "keyValue": "", "rpId": "example.org"}}}},
			map[string]any{"type": 2, "name": "Secure note", "notes": "text"},
			map[string]any{"type": 3, "name": "Card", "card": map[string]any{"cardholderName": "A B", "number": "4111",
				"expMonth": "1", "expYear": "2030", "code": "123", "brand": "Visa"}},
			map[string]any{"type": 4, "name": "Me", "identity": map[string]any{"firstName": "Al", "lastName": "B",
				"address1": "Street 1", "postalCode": "12345", "city": "Town", "country": "DE", "email": "a@example.org", "ssn": "x"}},
			map[string]any{"type": 5, "name": "Key", "sshKey": map[string]any{"privateKey": "", "publicKey": ""}},
			map[string]any{"type": 9, "name": "Future"},
			map[string]any{"type": 1, "name": "Gone", "deletedDate": "2024-01-01"},
		},
		"collections": []any{map[string]any{"id": "c1", "name": "Team"}},
	}
	b, err := json.Marshal(doc)
	noErr(t, err)
	return b
}

func TestBitwarden(t *testing.T) {
	pk, _ := crypto.GenerateSSHKey(crypto.SSHKindECDSA)
	doc := bitwardenDoc(t, pk.PKCS8())
	r := mustParse(t, FormatAuto, doc, opts(""))
	golden(t, "bitwarden", dump(r), goldenBitwarden)
	l := byTitle(t, r, "Login").Plain
	if field(l, items.KindUsername) != "u" || field(l, items.KindHidden, "Hidden") != "h" || l.TOTP == nil {
		t.Fatalf("%+v", l)
	}
	if strings.Join(l.Tags, ",") != "Work,Team" || l.Passkey == nil || l.Passkey.Counter != 3 {
		t.Fatal("tags or passkey")
	}
	if !bytes.Equal(l.Passkey.CredentialID, []byte{1, 2, 3}) || !hasNote(r.Skips, "Login", SkipPasskeyNoKey) {
		t.Fatal("passkey ids")
	}
	if c := byTitle(t, r, "Card").Plain; field(c, items.KindCardExpiry) != "01/2030" || field(c, items.KindCardCVV) != "123" {
		t.Fatal("card")
	}
	if me := byTitle(t, r, "Me").Plain; field(me, items.KindAddress) != "Street 1\n12345 Town\nDE" || field(me, items.KindHidden, "SSN") != "x" {
		t.Fatal("identity")
	}
	if !hasNote(r.Skips, "Key", SkipEmpty) && !hasNote(r.Skips, "Future", SkipType) {
		t.Fatal("skips")
	}
	if !hasNote(r.Skips, "Future", SkipType) || !hasNote(r.Skips, "Gone", SkipTrash) {
		t.Fatalf("%+v", r.Skips)
	}
	// password protected, PBKDF2 and Argon2id
	for _, kdf := range []struct {
		typ          int
		iter, mem, p uint64
	}{{bwKDFPBKDF2, 1000, 0, 0}, {bwKDFArgon2id, 1, 1, 1}} {
		enc := bitwardenEncrypted(t, "file password", kdf.typ, kdf.iter, kdf.mem, kdf.p, doc)
		if Detect(enc) != FormatBitwarden {
			t.Fatal("detect")
		}
		r := mustParse(t, FormatBitwarden, enc, opts("file password"))
		if len(r.Items) != len(mustParse(t, FormatBitwarden, doc, opts("")).Items) {
			t.Fatal("decrypted items")
		}
		_, err := Parse(FormatBitwarden, enc, opts("wrong"))
		wantErr(t, err, ErrPassword)
		_, err = Parse(FormatBitwarden, enc, opts(""))
		wantErr(t, err, ErrNeedPassword)
	}
	cases := map[string]struct {
		data []byte
		want error
	}{
		"restricted":     {[]byte(`{"encrypted": true, "data": "2.a|b|c"}`), ErrRestricted},
		"json":           {[]byte(`{"items": [}`), ErrFormat},
		"nesting":        {[]byte(strings.Repeat("[", MaxNesting+1)), ErrTooLarge},
		"kdf type":       {[]byte(`{"encrypted": true, "passwordProtected": true, "kdfType": 7}`), ErrUnsupported},
		"pbkdf2 hard":    {[]byte(`{"encrypted": true, "passwordProtected": true, "kdfIterations": 10000001}`), ErrKDFLimit},
		"pbkdf2 zero":    {[]byte(`{"encrypted": true, "passwordProtected": true, "kdfIterations": 0}`), ErrFormat},
		"argon memory":   {[]byte(`{"encrypted": true, "passwordProtected": true, "kdfType": 1, "kdfMemory": 2049, "kdfIterations": 1, "kdfParallelism": 1}`), ErrKDFLimit},
		"argon params":   {[]byte(`{"encrypted": true, "passwordProtected": true, "kdfType": 1, "kdfMemory": 1, "kdfIterations": 0, "kdfParallelism": 1}`), ErrFormat},
		"encstring type": {encWith(t, "0.abc"), ErrUnsupported},
		"encstring":      {encWith(t, "2.abc"), ErrFormat},
		"encstring b64":  {encWith(t, "2.!|b|c"), ErrFormat},
		"encstring size": {encWith(t, "2.AAAA|AAAA|AAAA"), ErrPassword},
	}
	for name, c := range cases {
		_, err := Parse(FormatBitwarden, c.data, opts("pw"))
		if err == nil {
			t.Fatal(name, "accepted")
		}
		wantErr(t, err, c.want)
	}
	var need *NeedKDF
	_, err := Parse(FormatBitwarden, []byte(`{"encrypted": true, "passwordProtected": true, "kdfIterations": 2000001}`), opts("pw"))
	if !asNeed(err, &need) || need.Cost.Kind != kdfPBKDF2 {
		t.Fatal(err)
	}
	_, err = Parse(FormatBitwarden, []byte(`{"encrypted": true, "passwordProtected": true, "kdfType": 1, "kdfMemory": 300, "kdfIterations": 1, "kdfParallelism": 1, "salt": "s"}`), opts("pw"))
	if !asNeed(err, &need) || need.Cost.Kind != "argon2id" || need.Cost.Memory != 300<<10 {
		t.Fatal(err)
	}
	// a correct MAC over an IV of the wrong size: the password is right, the file is malformed
	_, err = Parse(FormatBitwarden, badIVFile(t), opts("pw"))
	wantErr(t, err, ErrFormat)
	// a decrypted document that is itself encrypted is malformed
	inner := bitwardenEncrypted(t, "pw", bwKDFPBKDF2, 1, 0, 0, []byte(`{"encrypted": true}`))
	_, err = Parse(FormatBitwarden, inner, opts("pw"))
	wantErr(t, err, ErrFormat)
	inner = bitwardenEncrypted(t, "pw", bwKDFPBKDF2, 1, 0, 0, []byte(`{"items": [}`))
	_, err = Parse(FormatBitwarden, inner, opts("pw"))
	wantErr(t, err, ErrFormat)
	many := `{"items": [` + strings.TrimSuffix(strings.Repeat(`{"type": 2, "name": "n"},`, MaxItems+1), ",") + `]}`
	_, err = Parse(FormatBitwarden, []byte(many), opts(""))
	wantErr(t, err, ErrTooLarge)
}

// encWith is a password-protected file whose validation EncString is s.
func encWith(t *testing.T, s string) []byte {
	b, _ := json.Marshal(map[string]any{"encrypted": true, "passwordProtected": true, "kdfIterations": 1,
		"salt": "s", "encKeyValidation_DO_NOT_EDIT": s})
	return b
}

func TestBitwardenHelpers(t *testing.T) {
	if expiry("", "") != "" || expiry("12", "") != "12" || expiry("", "2030") != "2030" {
		t.Fatal("expiry")
	}
	if decodeUUID("xyz") != nil || decodeUUID(strings.Repeat("zz", 16)) != nil {
		t.Fatal("uuid")
	}
	if decodeB64("!") != nil || !bytes.Equal(decodeB64("AQ=="), []byte{1}) || !bytes.Equal(decodeB64("-_8"), []byte{0xfb, 0xff}) {
		t.Fatal("b64")
	}
	if kdfError(nil) != nil || kdfError(crypto.ErrKDFLimit) != ErrKDFLimit || kdfError(crypto.ErrKDFParams) != ErrFormat {
		t.Fatal("kdfError")
	}
	_, err := argonParams(crypto.Argon2id, make([]byte, 8), 16, crypto.MaxArgon2Iterations+1, 1)
	wantErr(t, err, ErrKDFLimit)
	_, err = argonParams(crypto.Argon2id, make([]byte, 8), 16, 1, crypto.MaxArgon2Parallelism+1)
	wantErr(t, err, ErrKDFLimit)
	o := opts("")
	if argonAllowed(&crypto.Argon2Params{Memory: 1 << 20, Iterations: 1, Parallelism: 1}, o) == nil {
		t.Fatal("memory")
	}
	if argonAllowed(&crypto.Argon2Params{Memory: 16, Iterations: 1, Parallelism: 17}, o) == nil {
		t.Fatal("lanes")
	}
	// passkeys that cannot be stored
	r := &Result{}
	b := newBuilder(items.TypeNote)
	setPasskey(r, b, &items.Passkey{PrivateKey: []byte{1}, CredentialID: []byte{1}, UserHandle: []byte{1}, RPID: "x"})
	b = newBuilder(items.TypeLogin)
	setPasskey(r, b, &items.Passkey{PrivateKey: []byte{1}, UserHandle: []byte{1}, RPID: "x"})
	setPasskey(r, b, &items.Passkey{PrivateKey: []byte{1}, CredentialID: []byte{1}, UserHandle: []byte{1}})
	setPasskey(r, b, &items.Passkey{PrivateKey: []byte{1}, CredentialID: []byte{1}, RPID: "x"})
	setPasskey(r, b, &items.Passkey{PrivateKey: []byte{1}, CredentialID: []byte{1}, UserHandle: []byte{1}, RPID: "x"})
	if len(r.Skips) != 5 || b.p.Passkey != nil {
		t.Fatal("passkey checks")
	}
}

func TestPPKImport(t *testing.T) {
	k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	kdf := &crypto.Argon2Params{Variant: crypto.Argon2id, Memory: 64, Iterations: 1, Parallelism: 1, Salt: []byte("12345678")}
	enc, _ := crypto.MarshalPPK(k, "laptop key", []byte("pp"), 3, kdf)
	r := mustParse(t, FormatAuto, []byte(enc), opts("pp"))
	p := byTitle(t, r, "laptop key").Plain
	if got, err := p.SSHKey(); err != nil || !bytes.Equal(got.Key.PublicBlob(), k.PublicBlob()) {
		t.Fatal(err)
	}
	plain, _ := crypto.MarshalPPK(k, "", nil, 2, nil)
	if byTitle(t, mustParse(t, FormatPPK, []byte(plain), opts("")), "PuTTY key") == nil {
		t.Fatal("default title")
	}
	_, err := Parse(FormatPPK, []byte(enc), opts(""))
	wantErr(t, err, ErrNeedPassword)
	_, err = Parse(FormatPPK, []byte(enc), opts("wrong"))
	wantErr(t, err, ErrPassword)
	_, err = Parse(FormatPPK, []byte("junk"), opts(""))
	wantErr(t, err, ErrFormat)
	heavy := *kdf
	heavy.Iterations = 65
	enc2, _ := crypto.MarshalPPK(k, "", []byte("pp"), 3, &heavy)
	var need *NeedKDF
	_, err = Parse(FormatPPK, []byte(enc2), opts("pp"))
	if !asNeed(err, &need) {
		t.Fatal(err)
	}
	broken := strings.Replace(enc, "Argon2-Passes: 1", "Argon2-Passes: 0", 1)
	_, err = Parse(FormatPPK, []byte(broken), opts("pp"))
	wantErr(t, err, ErrFormat)
	// a damaged unencrypted file
	damaged := strings.Replace(plain, "Private-MAC: ", "Private-MAC: 00", 1)
	_, err = Parse(FormatPPK, []byte(damaged[:len(damaged)-3]+"\n"), opts(""))
	wantErr(t, err, ErrFormat)
}

// badIVFile is a password-protected file whose validation string has a valid MAC over a 3-byte IV.
func badIVFile(t *testing.T) []byte {
	key, _ := crypto.PBKDF2SHA256([]byte("pw"), []byte("s"), 1, 32)
	enc, _ := crypto.HKDFExpand(key, []byte("enc"), 32)
	_ = enc
	mac, _ := crypto.HKDFExpand(key, []byte("mac"), 32)
	iv, ct := []byte{1, 2, 3}, make([]byte, 16)
	m := hmac.New(sha256.New, mac)
	m.Write(iv)
	m.Write(ct)
	s := "2." + base64.StdEncoding.EncodeToString(iv) + "|" + base64.StdEncoding.EncodeToString(ct) + "|" +
		base64.StdEncoding.EncodeToString(m.Sum(nil))
	return encWith(t, s)
}
