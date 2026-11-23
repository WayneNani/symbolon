package importer

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// More mapping cases, compared as a whole (golden), so that every mapped value is checked.

func TestBitwardenMappingGolden(t *testing.T) {
	ssh := sshFixtureKey(t)
	pk := passkeyFixture(t)
	doc := map[string]any{"encrypted": false, "items": []any{
		map[string]any{"type": 4, "name": "Full identity", "identity": map[string]any{"title": "Dr", "firstName": "A",
			"middleName": "M", "lastName": "B", "address1": "L1", "address2": "L2", "address3": "L3", "city": "C",
			"state": "S", "postalCode": "P", "country": "X", "company": "Co", "email": "e@example.org", "phone": "123",
			"ssn": "ssn", "username": "user", "passportNumber": "pp", "licenseNumber": "ll"}},
		map[string]any{"type": 5, "name": "Key", "sshKey": map[string]any{"privateKey": "  " + ssh.MarshalOpenSSH("", nil),
			"publicKey": ssh.AuthorizedKey("c")}},
		map[string]any{"type": 1, "name": "UUID passkey", "login": map[string]any{"fido2Credentials": []any{
			map[string]any{"credentialId": "00112233-4455-6677-8899-aabbccddeeff", "keyValue": base64.StdEncoding.EncodeToString(pk),
				"rpId": "example.org", "userHandle": "AQ", "userName": "n", "counter": "0"}}}},
		map[string]any{"type": 3, "name": "Card", "card": map[string]any{"expMonth": " 7 ", "expYear": " 2031 "}},
		map[string]any{"type": 1, "name": "Login only uris", "login": map[string]any{"uris": []any{map[string]any{"uri": "https://u.example"}}}},
	}}
	b, _ := json.Marshal(doc)
	r := mustParse(t, FormatBitwarden, b, opts(""))
	golden(t, "bitwarden-mapping", dump(r), goldenBitwardenMapping)
	if _, err := byTitle(t, r, "Key").Plain.SSHKey(); err != nil {
		t.Fatal(err)
	}
}

// sshFixtureKey is a fixed Ed25519 key (core/crypto test data, generated with ssh-keygen; test only).
func sshFixtureKey(t *testing.T) *crypto.SSHKey {
	k, err := crypto.ParseSSHPrivateKey(readFixture(t, "../crypto/testdata/ssh/ed25519"), nil)
	noErr(t, err)
	return k
}

// passkeyFixture is a fixed P-256 PKCS#8 key (the PKCS#8 form of a core/crypto test key; test only).
func passkeyFixture(t *testing.T) []byte {
	k, err := crypto.ParseSSHPrivateKey(readFixture(t, "../crypto/testdata/ssh/ecdsa256-sec1.pem"), nil)
	noErr(t, err)
	return k.PKCS8()
}

func TestOnePUXMappingGolden(t *testing.T) {
	itemsJSON := []any{
		map[string]any{"state": "active", "categoryUuid": "001", "overview": map[string]any{"title": "Fields"},
			"details": map[string]any{"loginFields": []any{
				map[string]any{"value": "u", "name": "login-name", "designation": "username"},
				map[string]any{"value": "hidden", "name": "pw-like", "fieldType": "P"},
				map[string]any{"value": "plain", "name": "other", "fieldType": "T"},
				map[string]any{"value": "e", "name": "email", "fieldType": "E"}},
				"sections": []any{map[string]any{"fields": []any{
					sectionField("tel", "phone", "555"), sectionField("menu", "menu", "choice"),
					sectionField("cc", "creditCardNumber", "4111"), sectionField("since", "monthYear", 202401)}}}}},
		map[string]any{"state": "active", "categoryUuid": "112", "overview": map[string]any{"title": "API"},
			"details": map[string]any{"sections": []any{map[string]any{"fields": []any{sectionField("credential", "concealed", "tok")}}}}},
	}
	z := zipOf(t, zfile{name: "export.data", data: opExport(t, itemsJSON)},
		zfile{name: "files/../evil", data: []byte("x")})
	_, err := Parse(Format1PUX, z, opts(""))
	wantErr(t, err, ErrFormat)
	for _, bad := range []string{"/abs", `a\b`, "a/../b", "files/.."} {
		z := zipOf(t, zfile{name: "export.data", data: opExport(t, itemsJSON)}, zfile{name: bad, data: []byte("x")})
		if _, err := Parse(Format1PUX, z, opts("")); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
	z = zipOf(t, zfile{name: "export.data", data: opExport(t, itemsJSON)}, zfile{name: "files/..x", data: []byte("x")})
	r := mustParse(t, Format1PUX, z, opts(""))
	golden(t, "1pux-mapping", dump(r), golden1PUXMapping)
}

func TestCSVMappingGolden(t *testing.T) {
	data := "Title,Name,Password,URL,Extra,guid,User,E-Mail\n" +
		"T,second name,p,https://u.example,x,g,user,mail@example.org\n"
	r := mustParse(t, FormatCSV, []byte(data), opts(""))
	golden(t, "csv-mapping", dump(r), goldenCSVMapping)
	o := opts("")
	o.Map = map[string]string{"username": "Name", "title": "Extra"}
	r = mustParse(t, FormatCSV, []byte(data), o)
	golden(t, "csv-mapping-map", dump(r), goldenCSVMappingMap)
}

func TestCXFMappingGolden(t *testing.T) {
	doc := map[string]any{"version": map[string]any{"major": 1}, "accounts": []any{map[string]any{"items": []any{
		map[string]any{"title": "Order", "scope": map[string]any{"urls": []string{"https://a.example"}}, "credentials": []any{
			map[string]any{"type": "credit-card", "number": ef("string", "1")},
			map[string]any{"type": "basic-auth", "username": ef("string", "u")},
			map[string]any{"type": "wifi", "ssid": ef("string", "net")},
			map[string]any{"type": "totp", "secret": "JBSWY3DP", "period": 30, "digits": 6, "algorithm": "sha1"},
			map[string]any{"type": "address", "b": ef("string", "2"), "a": ef("string", "1"), "type2": 1},
			map[string]any{"type": "api-key", "username": ef("string", "au")},
		}},
		map[string]any{"title": "Card only", "credentials": []any{
			map[string]any{"type": "credit-card", "fullName": ef("string", "F"), "pin": ef("concealed-string", "9"), "cardType": ef("string", "V")},
			map[string]any{"type": "totp", "secret": "JBSWY3DP", "period": 30, "digits": 6, "algorithm": "sha1"}}},
		map[string]any{"title": "Bad totps", "credentials": []any{
			map[string]any{"type": "basic-auth", "username": ef("string", "u")},
			map[string]any{"type": "totp", "secret": "!!", "algorithm": "sha1"},
			map[string]any{"type": "totp", "secret": "JBSWY3DP", "period": 999, "algorithm": "sha1"},
			map[string]any{"type": "totp", "secret": "JBSWY3DP", "digits": 9, "algorithm": "sha1"},
			map[string]any{"type": "totp", "secret": "JBSWY3DP", "issuer": string(make([]byte, 300)), "algorithm": "sha1"}}},
	}}}}
	b, _ := json.Marshal(doc)
	r := mustParse(t, FormatCXF, b, opts(""))
	golden(t, "cxf-mapping", dump(r), goldenCXFMapping)
}

var _ = items.TypeLogin
