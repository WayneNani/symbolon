package importer

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Cases that make every condition of the mapping code take both values (condition coverage, gobco).

func TestConditionCases(t *testing.T) {
	for _, a := range []string{"HMAC-SHA-1", "hmac-sha-512", "SHA1", ""} {
		var c otpConf
		if !c.setAlgorithm(a) {
			t.Fatal(a)
		}
	}
	for _, n := range []string{"securenote", "Secure Note", " note "} {
		if !csvNoteType(n) {
			t.Fatal(n)
		}
	}
	if csvNoteType("login") {
		t.Fatal("login")
	}
	for _, c := range []rune{';', ',', '\n'} {
		if !tagSeparator(c) {
			t.Fatal(c)
		}
	}
	// a second valid passkey on a login is reported
	r := &Result{}
	b := newBuilder(items.TypeLogin)
	b.p.Passkey = &items.Passkey{}
	setPasskey(r, b, &items.Passkey{PrivateKey: []byte{1}, CredentialID: []byte{1}, UserHandle: []byte{1}, RPID: "x"})
	if len(r.Skips) != 1 {
		t.Fatal("second passkey")
	}
}

func TestCXFConditionCases(t *testing.T) {
	doc := map[string]any{"version": map[string]any{"major": 1}, "accounts": []any{map[string]any{"items": []any{
		map[string]any{"title": "Docs", "credentials": []any{
			map[string]any{"type": "note"},
			map[string]any{"type": "identity-document", "id": "AA", "extensions": []any{}, "documentNumber": ef("string", "1")},
			map[string]any{"type": "passport", "passportNumber": ef("string", "2")},
			map[string]any{"type": "drivers-license", "licenseNumber": ef("string", "3")},
			map[string]any{"type": "api-key", "key": ef("concealed-string", "k")},
		}}}}}}
	b, _ := json.Marshal(doc)
	r := mustParse(t, FormatCXF, b, opts(""))
	p := byTitle(t, r, "Docs").Plain
	if p.Type != items.TypeIdentity || field(p, items.KindText, "documentNumber") != "1" || field(p, items.KindText, "licenseNumber") != "3" {
		t.Fatalf("%d fields", len(p.Fields))
	}
	// export of items without optional parts
	ssh, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	vaults := []ExportVault{{ID: []byte{1}, Name: "V", Items: []ExportItem{
		{ID: []byte{1}, Plain: &items.Plain{Type: items.TypeAPIKey, Title: "Bare"}},
		{ID: []byte{2}, Plain: &items.Plain{Type: items.TypeSSHKey, Title: "No comment",
			Fields: []items.Field{{Kind: items.KindSSHPrivateKey, Value: ssh.MarshalOpenSSH("", nil)}}}},
	}}}
	out, _ := ExportCXF(ExportAccount{ID: []byte{1}}, vaults, 1)
	r = mustParse(t, FormatCXF, out, opts(""))
	if byTitle(t, r, "Bare").Plain.Type != items.TypeAPIKey {
		t.Fatal("bare api key")
	}
	if k, err := byTitle(t, r, "No comment").Plain.SSHKey(); err != nil || k.Comment != "" {
		t.Fatal(err)
	}
}

func TestKDBXConditionCases(t *testing.T) {
	data := bytes.Repeat([]byte{0xcd}, 32)
	sum := crypto.Hash(data)
	kf := `<KeyFile><Meta><Version>2.00</Version></Meta><Key><Data Hash="` + hex.EncodeToString(sum[:4]) + `">` +
		hex.EncodeToString(data) + `</Data></Key></KeyFile>`
	if _, ok, err := xmlKeyFile([]byte(kf)); !ok || err != nil {
		t.Fatal("2.00", err)
	}
	ed, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	settings := []byte(`<EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey><Location><SelectedType>attachment` +
		`</SelectedType><AttachmentName>k</AttachmentName></Location></EntrySettings>`)
	s := defaultSpec()
	s.binaries = [][]byte{settings, []byte(ed.MarshalOpenSSH("", nil))}
	s.edit = func(st string, b []byte) []byte {
		if st == "header" {
			return append(b, field4(kdbxCustom, []byte{0, 1, 0})...)
		}
		return b
	}
	s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{
		{strs: [][3]string{{"Title", "Quiet"}}, bins: [][2]string{{keeAgentSettings, "0"}, {"k", "1"}}},
		{strs: [][3]string{{"Title", "Dup"}, {"Title", "Dup2"}, {"UserName", "u"}}, tags: "a,b\nc"},
	}})
	s.xml = string(bytes.Replace([]byte(s.xml), []byte("<Root>"), []byte(`<Root Foo="bar">`), 1))
	r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
	q := byTitle(t, r, "Quiet").Plain
	if q.Type != items.TypeSSHKey || q.SSH != nil || len(r.Hints) != 0 {
		t.Fatal("quiet keeagent")
	}
	d := byTitle(t, r, "Dup2").Plain
	if len(d.Tags) != 3 {
		t.Fatalf("tags %v", d.Tags)
	}
	_ = base64.StdEncoding
}
