package importer

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

func exportVaults(t *testing.T) ([]ExportVault, *crypto.SSHKey, []byte) {
	ssh, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	pk, _ := crypto.GenerateSSHKey(crypto.SSHKindECDSA)
	f := func(kind, label, value string) items.Field {
		return items.Field{Kind: kind, Label: label, Value: value}
	}
	enc := ssh.MarshalOpenSSH("comment", []byte("pp"))
	return []ExportVault{
		{ID: []byte{1}, Name: "Personal", Items: []ExportItem{
			{ID: []byte{1, 1}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Login", URLs: []string{"https://example.org"},
				Fields: []items.Field{f(items.KindUsername, "", "u"), f(items.KindPassword, "", "p"), f(items.KindPIN, "", "1234"),
					f(items.KindEmail, "Mail", "a@example.org"), f(items.KindDate, "", "2024-01-01")},
				TOTP:    &items.TOTP{Secret: []byte("12345678901234567890"), Algorithm: items.TOTPSHA256, Digits: 8, Period: 60, Issuer: "Ex", Account: "u"},
				Passkey: &items.Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, UserName: "u", PrivateKey: pk.PKCS8()},
				Notes:   "notes", Tags: []string{"t"}, SignIn: []items.SignIn{{Kind: items.SignInPush}}}},
			{ID: []byte{1, 2}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Counter",
				Passkey:     &items.Passkey{CredentialID: []byte{1}, RPID: "x", UserHandle: []byte{2}, PrivateKey: pk.PKCS8(), Counter: 4},
				Attachments: []items.AttachmentRef{{Name: "a"}}}},
			{ID: []byte{1, 3}, Plain: &items.Plain{Type: items.TypeCard, Title: "Card", Fields: []items.Field{
				f(items.KindCardNumber, "", "4111"), f(items.KindCardHolder, "", "A"), f(items.KindCardCVV, "", "123"),
				f(items.KindPIN, "", "0"), f(items.KindCardExpiry, "", "01/30")}}},
			{ID: []byte{1, 4}, Plain: &items.Plain{Type: items.TypeSSHKey, Title: "Key", Fields: []items.Field{
				f(items.KindSSHPrivateKey, "", enc), f(items.KindPassphrase, "", "pp"),
				f(items.KindSSHPublicKey, "", ssh.AuthorizedKey("comment"))}}},
			{ID: []byte{1, 5}, Plain: &items.Plain{Type: items.TypeSSHKey, Title: "Broken", Fields: []items.Field{f(items.KindSSHPrivateKey, "", "x")}}},
			{ID: []byte{1, 6}, Plain: &items.Plain{Type: items.TypeAPIKey, Title: "API", URLs: []string{"https://api.example.org"},
				Fields: []items.Field{f(items.KindAPIKey, "", "k"), f(items.KindUsername, "", "u"), f(items.KindAPISecret, "", "s")}}},
			{ID: []byte{1, 7}, Plain: &items.Plain{Type: items.TypeIdentity, Title: "Me", Fields: []items.Field{
				f(items.KindGivenName, "", "Al"), f(items.KindFamilyName, "", "B"), f(items.KindAddress, "", "Street"), f(items.KindCompany, "", "C")}}},
			{ID: []byte{1, 8}, Plain: &items.Plain{Type: items.TypeTOTP, Title: "OTP", TOTP: &items.TOTP{Secret: []byte{1, 2, 3}}}},
			{ID: []byte{1, 9}, Plain: &items.Plain{Type: items.TypeNote, Title: "Note", Notes: "text"}},
		}},
		{ID: []byte{2}, Name: "Team", Items: []ExportItem{
			{ID: []byte{2, 1}, Plain: &items.Plain{Type: items.TypeIdentity, Title: "Empty identity"}},
			{ID: []byte{2, 2}, Plain: &items.Plain{Type: items.TypeCard, Title: "Odd card", Fields: []items.Field{f(items.KindCardExpiry, "", "soon")}}},
		}},
	}, ssh, pk.PKCS8()
}

func TestExportCXFRoundTrip(t *testing.T) {
	vaults, ssh, pk := exportVaults(t)
	doc, notes := ExportCXF(ExportAccount{ID: []byte{9}, Handle: "alice"}, vaults, 1_800_000_000)
	for _, n := range []Note{{"Counter", OmitPasskey, true}, {"Counter", OmitAttachments, true}, {"Broken", OmitSSHKey, true}} {
		if !hasNote(notes, n.Title, n.Code) {
			t.Fatalf("note %+v missing: %+v", n, notes)
		}
	}
	var h map[string]any
	noErr(t, json.Unmarshal(doc, &h))
	if h["exporterRpId"] != CXFRPID || Detect(doc) != FormatCXF {
		t.Fatal("header")
	}
	r := mustParse(t, FormatCXF, doc, opts(""))
	l := byTitle(t, r, "Login").Plain
	if field(l, items.KindPassword) != "p" || l.TOTP.Digits != 8 || l.TOTP.Period != 60 || l.TOTP.Algorithm != items.TOTPSHA256 {
		t.Fatalf("login %+v", l.TOTP)
	}
	if !bytes.Equal(l.Passkey.PrivateKey, pk) || l.Notes != "notes" || field(l, items.KindHidden, "pin") != "1234" {
		t.Fatal("passkey/notes/pin")
	}
	if field(l, items.KindEmail, "Mail") != "a@example.org" || strings.Join(l.Tags, ",") != "t,Personal" {
		t.Fatalf("email/tags %v", l.Tags)
	}
	if c := byTitle(t, r, "Card").Plain; field(c, items.KindCardExpiry) != "2030-01" || field(c, items.KindCardCVV) != "123" {
		t.Fatal("card")
	}
	k, err := byTitle(t, r, "Key").Plain.SSHKey()
	if err != nil || !bytes.Equal(k.Key.PublicBlob(), ssh.PublicBlob()) || k.Comment != "comment" {
		t.Fatal("ssh", err)
	}
	if a := byTitle(t, r, "API").Plain; field(a, items.KindAPIKey) != "k" || field(a, items.KindHidden, items.KindAPISecret) != "s" {
		t.Fatal("api")
	}
	if me := byTitle(t, r, "Me").Plain; field(me, items.KindText, "given") != "Al" || field(me, items.KindText, "streetAddress") != "Street" {
		t.Fatal("identity")
	}
	if o := byTitle(t, r, "OTP").Plain; o.Type != items.TypeTOTP || !bytes.Equal(o.TOTP.Secret, []byte{1, 2, 3}) {
		t.Fatal("totp")
	}
	if field(byTitle(t, r, "Odd card").Plain, items.KindText, items.KindCardExpiry) != "soon" {
		t.Fatal("odd expiry")
	}
}

func TestExportCSVRoundTrip(t *testing.T) {
	vaults, _, _ := exportVaults(t)
	doc, notes := ExportCSV(vaults)
	if !hasNote(notes, "Card", OmitFields) || !hasNote(notes, "Counter", OmitAttachments) || !hasNote(notes, "Login", OmitSignIn) {
		t.Fatalf("%+v", notes)
	}
	r := mustParse(t, FormatAuto, doc, opts(""))
	l := byTitle(t, r, "Login").Plain
	if field(l, items.KindUsername) != "u" || field(l, items.KindPassword) != "p" || l.TOTP == nil || l.TOTP.Digits != 8 {
		t.Fatal("login")
	}
	if strings.Join(l.Tags, ",") != "t,Personal" || !strings.Contains(l.Notes, "pin: 1234") {
		t.Fatalf("tags/notes %v", l.Tags)
	}
	if n := byTitle(t, r, "Note").Plain; n.Type != items.TypeNote || n.Notes != "text" {
		t.Fatal("note")
	}
	if !strings.Contains(OTPAuthURI(&items.TOTP{Secret: []byte{1}}, "T"), "otpauth://totp/T?secret=AE") {
		t.Fatal("uri")
	}
}

func TestYearMonth(t *testing.T) {
	cases := map[string]string{"01/2030": "2030-01", "1/2030": "", "01/30": "2030-01", "ab/2030": "", "01/203": "", "x": ""}
	for in, want := range cases {
		used := []bool{false}
		if got := yearMonth([]items.Field{{Kind: items.KindCardExpiry, Value: in}}, used); got != want {
			t.Fatalf("%s: %q", in, got)
		}
	}
	if yearMonth([]items.Field{{Kind: items.KindText, Value: "01/2030"}}, []bool{false}) != "" {
		t.Fatal("other kind")
	}
}

// goldenVaults are export inputs with fixed key material (core/crypto test keys).
func goldenVaults(t *testing.T) []ExportVault {
	f := func(kind, label, value string) items.Field {
		return items.Field{Kind: kind, Label: label, Value: value}
	}
	ssh := sshFixtureKey(t)
	pk := passkeyFixture(t)
	return []ExportVault{{ID: []byte{1}, Name: "V", Items: []ExportItem{
		{ID: []byte{7}, Plain: &items.Plain{Type: items.TypeCard, Title: "Full card", Fields: []items.Field{
			f(items.KindCardNumber, "", "4111"), f(items.KindCardCVV, "", "123"), f(items.KindPIN, "", "0000")}}},
		{ID: []byte{8}, Plain: &items.Plain{Type: items.TypeSSHKey, Title: "Key", Fields: []items.Field{
			f(items.KindSSHPrivateKey, "", ssh.MarshalOpenSSH("", nil)), f(items.KindPassphrase, "", "unused"),
			f(items.KindSSHPublicKey, "", ssh.AuthorizedKey("laptop"))}}},
		{ID: []byte{9}, Plain: &items.Plain{Type: items.TypeSSHKey, Title: "Key without comment", Fields: []items.Field{
			f(items.KindSSHPrivateKey, "", ssh.MarshalOpenSSH("", nil))}}},
		{ID: []byte{10}, Plain: &items.Plain{Type: items.TypeAPIKey, Title: "Full API", URLs: []string{"https://api.example"},
			Fields: []items.Field{f(items.KindAPIKey, "", "k"), f(items.KindUsername, "", "u")}}},
		{ID: []byte{11}, Plain: &items.Plain{Type: items.TypeIdentity, Title: "Full identity", Fields: []items.Field{
			f(items.KindGivenName, "", "G"), f(items.KindFamilyName, "", "F"), f(items.KindAddress, "", "Street 1")}}},
		{ID: []byte{12}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Passkey", Passkey: &items.Passkey{CredentialID: []byte{1},
			RPID: "example.org", UserHandle: []byte{2}, UserName: "u", PrivateKey: pk}}},
		{ID: []byte{1}, Plain: &items.Plain{Type: items.TypeLogin, Title: "L", URLs: []string{"https://a.example", "https://b.example"},
			Tags: []string{"t"}, Notes: "n", Fields: []items.Field{f(items.KindPassword, "", "p"), f(items.KindUsername, "", "u"),
				f(items.KindUsername, "", "u2"), f(items.KindDate, "Born", "2000-01-01")},
			TOTP: &items.TOTP{Secret: []byte{1, 2}, Issuer: "I", Account: "A"}}},
		{ID: []byte{2}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Only user", Fields: []items.Field{f(items.KindUsername, "", "u")},
			TOTP: &items.TOTP{Secret: []byte{3}, Algorithm: items.TOTPSHA512, Digits: 8, Period: 60}}},
		{ID: []byte{3}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Empty login"}},
		{ID: []byte{4}, Plain: &items.Plain{Type: items.TypeCard, Title: "C", Fields: []items.Field{f(items.KindCardHolder, "", "H"),
			f(items.KindCardExpiry, "", "12/2031"), f(items.KindText, "Note", "x")}}},
		{ID: []byte{5}, Plain: &items.Plain{Type: items.TypeIdentity, Title: "Only surname", Fields: []items.Field{f(items.KindFamilyName, "", "S")}}},
		{ID: []byte{6}, Plain: &items.Plain{Type: items.TypeAPIKey, Title: "K", Fields: []items.Field{f(items.KindUsername, "", "u")}}},
	}}}
}

func TestExportGolden(t *testing.T) {
	doc, notes := ExportCXF(ExportAccount{ID: []byte{9}, Handle: "h"}, goldenVaults(t), 7)
	golden(t, "export-cxf", redactKeys(string(doc))+"\n", goldenExportCXF)
	if len(notes) != 0 {
		t.Fatalf("%+v", notes)
	}
	csv, notes := ExportCSV(goldenVaults(t))
	golden(t, "export-csv", redactKeys(string(csv)), goldenExportCSV)
	if len(notes) != 8 {
		t.Fatalf("%+v", notes)
	}
}

var (
	pemKeyRE  = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	jsonKeyRE = regexp.MustCompile(`"(privateKey|key)": "[^"]*"`)
)

// redactKeys replaces private key material in an export by placeholders (keys are checked by the round-trip
// tests; the goldens stay free of key material).
func redactKeys(s string) string {
	s = pemKeyRE.ReplaceAllString(s, "<private key>")
	return jsonKeyRE.ReplaceAllString(s, `"$1": "<key>"`)
}
