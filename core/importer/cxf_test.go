package importer

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

func ef(t, v string) map[string]any { return map[string]any{"fieldType": t, "value": v} }

func cxfDoc(t *testing.T, pk, ssh []byte) []byte {
	b64 := base64.RawURLEncoding.EncodeToString
	creds := func(c ...map[string]any) []any {
		out := make([]any, len(c))
		for i := range c {
			out[i] = c[i]
		}
		return out
	}
	doc := map[string]any{
		"version": map[string]any{"major": 1, "minor": 1}, "exporterRpId": "provider.example", "exporterDisplayName": "P",
		"timestamp": 1, "accounts": []any{map[string]any{
			"id": "AQ", "username": "", "email": "a@example.org",
			"collections": []any{map[string]any{"id": "Yw", "title": "Work", "items": []any{map[string]any{"item": "aTE"}},
				"subCollections": []any{map[string]any{"id": "ZA", "title": "Dev", "items": []any{map[string]any{"item": "aTE"}}}}}},
			"items": []any{
				map[string]any{"id": "aTE", "title": "Login", "scope": map[string]any{"urls": []string{"https://example.org"}, "androidApps": []any{}},
					"tags": []string{"t1"}, "credentials": creds(
						map[string]any{"type": "basic-auth", "username": ef("string", "u"), "password": ef("concealed-string", "p")},
						map[string]any{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "period": 30, "digits": 6, "algorithm": "sha256", "issuer": "Ex"},
						map[string]any{"type": "passkey", "credentialId": b64([]byte{1, 2}), "rpId": "example.org", "username": "u",
							"userDisplayName": "U", "userHandle": b64([]byte{3}), "key": b64(pk)},
						map[string]any{"type": "note", "content": ef("string", "hello")},
						map[string]any{"type": "file", "id": "Zg", "name": "a.pdf", "decryptedSize": 1, "integrityHash": "AA"},
						map[string]any{"type": "item-reference"},
						map[string]any{"type": "unknown-thing"},
						map[string]any{"type": "custom-fields", "fields": []any{ef("concealed-string", "c"), ef("email", "e@example.org"), ef("date", "2024-01-01"), ef("number", "7")}},
						map[string]any{"type": "generated-password", "password": "gen"})},
				map[string]any{"id": "aTI", "title": "Card", "credentials": creds(
					map[string]any{"type": "credit-card", "number": ef("concealed-string", "4111"), "fullName": ef("string", "A"),
						"verificationNumber": ef("concealed-string", "123"), "pin": ef("concealed-string", "0000"),
						"expiryDate": ef("year-month", "2030-01"), "cardType": ef("string", "Visa")})},
				map[string]any{"id": "aTM", "title": "Key", "credentials": creds(
					map[string]any{"type": "ssh-key", "keyType": "ssh-ed25519", "privateKey": b64(ssh), "keyComment": "c"})},
				map[string]any{"id": "aTQ", "title": "API", "credentials": creds(
					map[string]any{"type": "api-key", "key": ef("concealed-string", "k"), "username": ef("string", "u"), "url": ef("string", "https://api.example.org")})},
				map[string]any{"id": "aTU", "title": "Wifi", "credentials": creds(
					map[string]any{"type": "wifi", "ssid": ef("string", "net"), "passphrase": ef("concealed-string", "wp")})},
				map[string]any{"id": "aTY", "title": "Me", "credentials": creds(
					map[string]any{"type": "person-name", "given": ef("string", "Al"), "surname": ef("string", "B"), "broken": 5},
					map[string]any{"type": "address", "city": ef("string", "Town")})},
				map[string]any{"id": "aTc", "title": "OTP only", "credentials": creds(
					map[string]any{"type": "totp", "secret": "JBSWY3DP", "period": 30, "digits": 6, "algorithm": "md5"},
					map[string]any{"type": "totp", "secret": "!!", "period": 30, "digits": 6, "algorithm": "sha1"},
					map[string]any{"type": "totp", "secret": "JBSWY3DP", "period": 999, "digits": 6, "algorithm": "sha1"},
					map[string]any{"type": "totp", "secret": "JBSWY3DP", "period": 30, "digits": 9, "algorithm": "sha1"},
					map[string]any{"type": "totp", "secret": "JBSWY3DP", "period": 0, "digits": 0, "algorithm": "sha1", "issuer": strings.Repeat("i", 300)},
					map[string]any{"type": "totp", "secret": "JBSWY3DP", "algorithm": "sha512"},
					map[string]any{"type": "ssh-key", "privateKey": "!!"})},
			}}},
	}
	b, err := json.Marshal(doc)
	noErr(t, err)
	return b
}

func TestCXF(t *testing.T) {
	pk, _ := crypto.GenerateSSHKey(crypto.SSHKindECDSA)
	ssh, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	r := mustParse(t, FormatAuto, cxfDoc(t, pk.PKCS8(), ssh.PKCS8()), opts(""))
	golden(t, "cxf", dump(r), goldenCXF)
	l := byTitle(t, r, "Login").Plain
	if l.Type != items.TypeLogin || field(l, items.KindPassword) != "p" || l.TOTP == nil || l.TOTP.Algorithm != items.TOTPSHA256 {
		t.Fatalf("%+v", l)
	}
	if l.Passkey == nil || l.Notes != "hello" || strings.Join(l.Tags, ",") != "t1,Work,Work/Dev" {
		t.Fatalf("passkey/notes/tags %v", l.Tags)
	}
	if field(l, items.KindHidden, "Generated password") != "gen" || field(l, items.KindEmail) != "e@example.org" ||
		field(l, items.KindDate) != "2024-01-01" || field(l, items.KindText) != "7" {
		t.Fatalf("custom %+v", l.Fields)
	}
	for _, code := range []string{SkipFile, SkipReference, SkipCredential} {
		if !hasNote(r.Skips, "Login", code) {
			t.Fatal(code)
		}
	}
	if c := byTitle(t, r, "Card").Plain; c.Type != items.TypeCard || field(c, items.KindCardExpiry) != "2030-01" {
		t.Fatal("card")
	}
	k := byTitle(t, r, "Key").Plain
	if got, err := k.SSHKey(); err != nil || !bytes.Equal(got.Key.PublicBlob(), ssh.PublicBlob()) || got.Comment != "c" {
		t.Fatal("ssh", err)
	}
	if a := byTitle(t, r, "API").Plain; a.Type != items.TypeAPIKey || field(a, items.KindAPIKey) != "k" || a.URLs[0] != "https://api.example.org" {
		t.Fatal("api")
	}
	if w := byTitle(t, r, "Wifi").Plain; w.Type != items.TypeNote || field(w, items.KindHidden) != "wp" {
		t.Fatal("wifi")
	}
	if me := byTitle(t, r, "Me").Plain; me.Type != items.TypeIdentity || field(me, items.KindText, "given") != "Al" || field(me, items.KindText, "city") != "Town" {
		t.Fatalf("identity %+v", me.Fields)
	}
	o := byTitle(t, r, "OTP only").Plain
	if o.Type != items.TypeTOTP || o.TOTP == nil || o.TOTP.Algorithm != items.TOTPSHA512 {
		t.Fatalf("otp only %+v", o.TOTP)
	}
	if !hasNote(r.Skips, "OTP only", SkipTOTP) || !hasNote(r.Skips, "OTP only", SkipSSHKey) {
		t.Fatal("otp skips")
	}
	for name, c := range map[string]struct {
		data string
		want error
	}{
		"json":     {`{"version": 1`, ErrFormat},
		"version":  {`{"version": {"major": 2}}`, ErrUnsupported},
		"nesting":  {strings.Repeat("[", MaxNesting+1), ErrTooLarge},
		"account":  {`{"version": {"major": 1}, "accounts": [5]}`, ErrFormat},
		"too many": {`{"version": {"major": 1}, "accounts": [{"items": [` + strings.TrimSuffix(strings.Repeat(`{"title": "x", "credentials": []},`, MaxItems+1), ",") + `]}]}`, ErrTooLarge},
	} {
		_, err := Parse(FormatCXF, []byte(c.data), opts(""))
		if err == nil {
			t.Fatal(name, "accepted")
		}
		wantErr(t, err, c.want)
	}
}

func opExport(t *testing.T, items []any) []byte {
	b, err := json.Marshal(map[string]any{"accounts": []any{map[string]any{"vaults": []any{
		map[string]any{"attrs": map[string]any{"name": "Private"}, "items": items}}}}})
	noErr(t, err)
	return b
}

func opItemJSON(title, state, cat string, details map[string]any) map[string]any {
	return map[string]any{"state": state, "categoryUuid": cat, "details": details,
		"overview": map[string]any{"title": title, "url": "https://one.example", "tags": []string{"tag"},
			"urls": []any{map[string]any{"url": "https://two.example"}}}}
}

func sectionField(title, kind string, v any) map[string]any {
	return map[string]any{"title": title, "value": map[string]any{kind: v}}
}

func TestOnePUX(t *testing.T) {
	ssh, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	itemsJSON := []any{
		opItemJSON("Login", "active", "001", map[string]any{
			"loginFields": []any{map[string]any{"value": "u", "name": "username", "designation": "username"},
				map[string]any{"value": "p", "name": "password", "designation": "password"},
				map[string]any{"value": "pin", "name": "pin", "fieldType": "P"},
				map[string]any{"value": "x", "name": "other", "fieldType": "T"}},
			"notesPlain": "notes",
			"sections": []any{map[string]any{"title": "S", "fields": []any{
				sectionField("one-time password", "totp", "otpauth://totp/x?secret=JBSWY3DP"),
				sectionField("secret", "concealed", "c"),
				sectionField("mail", "email", map[string]any{"email_address": "a@example.org"}),
				sectionField("mail2", "email", "b@example.org"),
				sectionField("tel", "phone", "123"),
				sectionField("site", "url", "https://three.example"),
				sectionField("born", "date", 1700000000),
				sectionField("home", "address", map[string]any{"street": "S 1", "city": "T", "zip": "1", "country": "de"}),
				sectionField("weird", "menu", []int{1}),
				sectionField("pk", "passkey", map[string]any{"credentialId": "x"}),
				sectionField("file", "file", map[string]any{"fileName": "doc.pdf", "documentId": "d1"}),
			}}}}),
		opItemJSON("Password", "active", "005", map[string]any{"password": "pw"}),
		opItemJSON("Card", "active", "002", map[string]any{"sections": []any{map[string]any{"fields": []any{
			sectionField("number", "creditCardNumber", "4111")}}}}),
		opItemJSON("Key", "active", "114", map[string]any{"sections": []any{map[string]any{"fields": []any{
			sectionField("private key", "sshKey", map[string]any{"privateKey": ssh.MarshalOpenSSH("", nil)})}}}}),
		opItemJSON("API", "active", "112", map[string]any{"sections": []any{map[string]any{"fields": []any{
			sectionField("credential", "concealed", "tok")}}}}),
		opItemJSON("Doc", "active", "006", map[string]any{"documentAttributes": map[string]any{"fileName": "scan.png", "documentId": "d2"}}),
		opItemJSON("Router", "active", "109", map[string]any{"notesPlain": "n"}),
		opItemJSON("Old", "archived", "001", map[string]any{}),
		opItemJSON("Gone", "deleted", "001", map[string]any{}),
		opItemJSON("Huge", "active", "006", map[string]any{"documentAttributes": map[string]any{"fileName": "big.bin", "documentId": "d3"}}),
	}
	z := zipOf(t, zfile{name: "export.attributes", data: []byte(`{"version": 3}`)},
		zfile{name: "export.data", data: opExport(t, itemsJSON)},
		zfile{name: "files/d1__doc.pdf", data: []byte("%PDF")},
		zfile{name: "files/d2__scan.png", data: []byte("png"), method: 8},
		zfile{name: "files/d3__big.bin", data: make([]byte, 10)})
	r := mustParse(t, FormatAuto, z, opts(""))
	golden(t, "1pux", dump(r), golden1PUX)
	l := byTitle(t, r, "Login")
	p := l.Plain
	if field(p, items.KindUsername) != "u" || field(p, items.KindPassword) != "p" || field(p, items.KindHidden, "pin") != "pin" {
		t.Fatalf("%+v", p.Fields)
	}
	if p.TOTP == nil || len(p.URLs) != 3 || field(p, items.KindEmail, "mail") != "a@example.org" || field(p, items.KindEmail, "mail2") != "b@example.org" {
		t.Fatalf("totp/urls/email %+v %v", p.TOTP, p.URLs)
	}
	if field(p, items.KindDate) != "1700000000" || field(p, items.KindText, "home") != "S 1\n1 T\nde" || field(p, items.KindText, "weird") != "" {
		t.Fatal("date/address")
	}
	if len(l.Attachments) != 1 || l.Attachments[0].MediaType != "application/pdf" || !hasNote(r.Skips, "Login", SkipPasskeyNoKey) {
		t.Fatal("attachment or passkey note")
	}
	if strings.Join(p.Tags, ",") != "Private,tag" {
		t.Fatalf("tags %v", p.Tags)
	}
	if field(byTitle(t, r, "Password").Plain, items.KindPassword) != "pw" || field(byTitle(t, r, "Card").Plain, items.KindCardNumber) != "4111" {
		t.Fatal("password/card")
	}
	if _, err := byTitle(t, r, "Key").Plain.SSHKey(); err != nil {
		t.Fatal(err)
	}
	if field(byTitle(t, r, "API").Plain, items.KindAPIKey) != "tok" || byTitle(t, r, "Router").Plain.Type != items.TypeNote {
		t.Fatal("api/router")
	}
	if d := byTitle(t, r, "Doc"); d.Plain.Type != items.TypeFile || string(d.Attachments[0].Data) != "png" || d.Attachments[0].MediaType != "image/png" {
		t.Fatal("document")
	}
	if !hasNote(r.Skips, "Old", SkipArchived) || !hasNote(r.Skips, "Gone", SkipTrash) {
		t.Fatal("state skips")
	}
}

func TestOnePUXHostile(t *testing.T) {
	data := opExport(t, []any{opItemJSON("Doc", "active", "006", map[string]any{"documentAttributes": map[string]any{"fileName": "a", "documentId": "x"}})})
	cases := map[string]struct {
		zip  []byte
		want error
	}{
		"not zip":        {[]byte("PK\x03\x04junk"), ErrFormat},
		"no data":        {zipOf(t, zfile{name: "other", data: []byte("x")}), ErrFormat},
		"traversal":      {zipOf(t, zfile{name: "../export.data", data: data}), ErrFormat},
		"absolute":       {zipOf(t, zfile{name: "/export.data", data: data}), ErrFormat},
		"backslash":      {zipOf(t, zfile{name: `files\x`, data: data}), ErrFormat},
		"json":           {zipOf(t, zfile{name: "export.data", data: []byte("{")}), ErrFormat},
		"nesting":        {zipOf(t, zfile{name: "export.data", data: []byte(strings.Repeat("[", MaxNesting+1))}), ErrTooLarge},
		"missing file":   {zipOf(t, zfile{name: "export.data", data: data}), ErrFormat},
		"bad file field": {zipOf(t, zfile{name: "export.data", data: opExport(t, []any{opItemJSON("X", "active", "001", map[string]any{"sections": []any{map[string]any{"fields": []any{sectionField("f", "file", 5)}}}})})}), ErrFormat},
		"method":         {withMethod(zipOf(t, zfile{name: "export.data", data: data, method: zip.Store}), 99), ErrFormat},
	}
	for name, c := range cases {
		_, err := Parse(Format1PUX, c.zip, opts(""))
		if err == nil {
			t.Fatal(name, "accepted")
		}
		wantErr(t, err, c.want)
	}
	var many []zfile
	for i := range MaxZipEntries + 1 {
		many = append(many, zfile{name: "f" + strings.Repeat("x", i%7) + string(rune('a'+i%26)), method: zip.Store})
	}
	_, err := Parse(Format1PUX, zipOf(t, many...), opts(""))
	wantErr(t, err, ErrTooLarge)
}

// TestOnePUXSizes checks the size limits of the archive reader on declared and actual sizes.
func TestOnePUXSizes(t *testing.T) {
	open := func(size uint64, read uint64, limit uint64) error {
		raw := zipOf(t, zfile{name: "f", data: []byte("0123456789")})
		z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		noErr(t, err)
		f := z.File[0]
		f.UncompressedSize64 = size
		a := &onepux{files: map[string]*zip.File{"f": f}, read: read}
		_, err = a.open("f", limit)
		return err
	}
	if open(10, 0, 10) != nil {
		t.Fatal("exact limit")
	}
	wantErr(t, open(10, 0, 9), ErrTooLarge)
	wantErr(t, open(10, MaxUnzipped-9, 100), ErrTooLarge)
	if open(10, MaxUnzipped-10, 100) != nil {
		t.Fatal("exact total")
	}
	wantErr(t, open(9, 0, 100), ErrFormat)  // more data than declared
	wantErr(t, open(11, 0, 100), ErrFormat) // less data than declared
	// an attachment over its limit is reported, the item stays
	r := &Result{}
	b := newBuilder(items.TypeNote)
	z, _ := zip.NewReader(bytes.NewReader(zipOf(t, zfile{name: "files/d__a", data: []byte("x")})), int64(len(zipOf(t, zfile{name: "files/d__a", data: []byte("x")}))))
	z.File[0].UncompressedSize64 = MaxAttachment + 1
	a := &onepux{files: map[string]*zip.File{"files/d__a": z.File[0]}}
	noErr(t, a.attach(r, b, &opFile{FileName: "a", DocumentID: "d"}))
	if !hasNote(r.Skips, "", SkipAttachment) || len(b.atts) != 0 {
		t.Fatal("oversized attachment")
	}
}

// withMethod sets the compression method of the only entry of a stored zip archive.
func withMethod(z []byte, m uint16) []byte {
	z[8], z[9] = byte(m), byte(m>>8)
	i := bytes.Index(z, []byte("PK\x01\x02"))
	z[i+10], z[i+11] = byte(m), byte(m>>8)
	return z
}
