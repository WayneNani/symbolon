package importer

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Fuzz targets of every parser (docs/engineering.md, testing standard 6). The KDF limits are tiny, so that a fuzzed
// file asks for confirmation instead of running an expensive derivation.

var fuzzKDF = KDFLimits{ArgonMemory: 64, ArgonIterations: 1, ArgonParallelism: 1, AESRounds: 100, PBKDF2: 100}

// checkResult verifies the invariants of a successful parse: every item is valid for the parent (IE-9) and the
// counts are within the limits.
func checkResult(t *testing.T, r *Result, err error) {
	t.Helper()
	if err != nil {
		var need *NeedKDF
		if errors.As(err, &need) {
			return
		}
		var e Error
		if !errors.As(err, &e) {
			t.Fatalf("untyped error %v", err)
		}
		return
	}
	if r.count() > MaxItems {
		t.Fatal("too many records")
	}
	var buf bytes.Buffer
	if err := WriteStream(&buf, "x", r, nil); err != nil {
		t.Fatal(err)
	}
	got, err := ReadStream(&buf, DefaultStreamLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Result.Items) != len(r.Items) {
		t.Fatalf("%d of %d items valid for the parent", len(got.Result.Items), len(r.Items))
	}
}

func fuzzOpts(password []byte) *Options {
	return &Options{Password: password, UsePassword: true, KDF: fuzzKDF}
}

func FuzzKDBX(f *testing.F) {
	s := defaultSpec()
	s.argonM, s.argonI = 64<<10, 1
	s.xml = kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "x"},
		{"Password", "p", "p"}, {"otp", "JBSWY3DP"}}, bins: [][2]string{{"a", "0"}}}}})
	s.binaries = [][]byte{[]byte("data")}
	f.Add(s.write(f))
	s.kdf, s.rounds = kdbxAESKDF, 10
	f.Add(s.write(f))
	s.major, s.cipher, s.compress = 3, crypto.KDBXCipherAES256, false
	f.Add(s.write(f))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(FormatKDBX, data, fuzzOpts([]byte("pw")))
		checkResult(t, r, err)
	})
}

// FuzzKDBXXML fuzzes the XML stage behind the cryptography.
func FuzzKDBXXML(f *testing.F) {
	f.Add([]byte(kdbxXML("<RecycleBinUUID>Yg==</RecycleBinUUID>", kgroup{name: "R", uuid: "cg==", entries: []kentry{
		{strs: [][3]string{{"Title", "x"}, {"UserName", "u"}, {"TimeOtp-Secret-Base32", "JBSWY3DP"}}, tags: "a;b"}},
		groups: []kgroup{{name: "B", uuid: "Yg==", entries: []kentry{{strs: [][3]string{{"Title", "d"}}}}}}})))
	f.Fuzz(func(t *testing.T, data []byte) {
		root, err := parseXML(data, nil, 10_000)
		if err != nil {
			return
		}
		r := &Result{}
		doc := &kdbxDoc{root: root}
		checkResult(t, r, doc.items(r, fuzzOpts(nil)))
	})
}

func FuzzKeyFile(f *testing.F) {
	f.Add([]byte(`<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>`))
	f.Add(bytes.Repeat([]byte("a"), 64))
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := keyFileKey(data)
		if err == nil {
			if len(k) != 32 {
				t.Fatal("key size")
			}
		}
	})
}

func FuzzKeeAgent(f *testing.F) {
	f.Add(utf16LE(`<EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey></EntrySettings>`))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = parseKeeAgent(data) })
}

func FuzzCSV(f *testing.F) {
	f.Add([]byte("title,username,password,url,totp\nx,u,p,https://e.example,JBSWY3DP\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(FormatCSV, data, fuzzOpts(nil))
		checkResult(t, r, err)
	})
}

func FuzzBitwarden(f *testing.F) {
	pk, _ := crypto.GenerateSSHKey(crypto.SSHKindECDSA)
	f.Add(bitwardenDoc(&testing.T{}, pk.PKCS8()))
	f.Add(bitwardenEncrypted(f, "pw", bwKDFPBKDF2, 10, 0, 0, []byte(`{"items": []}`)))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(FormatBitwarden, data, fuzzOpts([]byte("pw")))
		checkResult(t, r, err)
	})
}

func FuzzCXF(f *testing.F) {
	// small seeds: the fuzzer minimises every new input, which takes long for a large one
	for _, s := range []string{
		`{"version":{"major":1},"accounts":[{"items":[{"title":"t","scope":{"urls":["https://e.example"]},"credentials":[` +
			`{"type":"basic-auth","username":{"fieldType":"string","value":"u"}},` +
			`{"type":"totp","secret":"JBSWY3DP","period":30,"digits":6,"algorithm":"sha1"}]}]}]}`,
		`{"version":{"major":1},"accounts":[{"collections":[{"title":"c","items":[{"item":"aQ"}]}],"items":[{"id":"aQ",` +
			`"title":"n","credentials":[{"type":"note","content":{"fieldType":"string","value":"x"}},` +
			`{"type":"custom-fields","fields":[{"fieldType":"concealed-string","value":"s"}]}]}]}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(FormatCXF, data, fuzzOpts(nil))
		checkResult(t, r, err)
	})
}

func Fuzz1PUX(f *testing.F) {
	data := opExport(&testing.T{}, []any{opItemJSON("L", "active", "001", map[string]any{"password": "p"})})
	f.Add(zipOf(f, zfile{name: "export.data", data: data}, zfile{name: "files/d__a", data: []byte("x")}))
	f.Fuzz(func(t *testing.T, z []byte) {
		r, err := Parse(Format1PUX, z, fuzzOpts(nil))
		checkResult(t, r, err)
	})
}

func FuzzPPK(f *testing.F) {
	k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	text, _ := crypto.MarshalPPK(k, "c", nil, 3, nil)
	f.Add([]byte(text))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(FormatPPK, data, fuzzOpts([]byte("pw")))
		checkResult(t, r, err)
	})
}

// FuzzReadStream: the parent's stream reader never panics and accepts only valid items within the limits.
func FuzzReadStream(f *testing.F) {
	var buf bytes.Buffer
	_ = WriteStream(&buf, "full", &Result{Items: []Item{{Plain: &items.Plain{Type: items.TypeNote, Title: "n"},
		Attachments: []Attachment{{Name: "a", MediaType: "b", Data: []byte("c")}}}}, Skips: []Note{{Title: "s", Code: "c"}}}, nil)
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ReadStream(bytes.NewReader(data), StreamLimits{Total: 1 << 20, Items: 100, Attachment: 1 << 16,
			AttachmentTotal: 1 << 17})
		if err != nil {
			if !errors.Is(err, ErrStream) {
				t.Fatal(err)
			}
			return
		}
		if got.Result == nil {
			return
		}
		for _, it := range got.Result.Items {
			if _, code := Validate(mustEncode(t, it.Plain), false, it.Attachments); code != "" {
				if it.Plain.Type != items.TypeFile {
					t.Fatalf("invalid item accepted: %s", code)
				}
			}
		}
	})
}

func mustEncode(t *testing.T, p *items.Plain) []byte {
	b, err := encodePending(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FuzzSymbolon fuzzes the plaintext document of the own export (IE-23).
func FuzzSymbolon(f *testing.F) {
	f.Add(sampleDoc(f))
	f.Add(docWith(f, "shared", "team", rev(items.TypeLogin, "x", func(r *SymRevision) {
		r.TOTP = &SymTOTP{Secret: "GEZDGNBV"}
		r.Passkey = &SymPasskey{CredentialID: "AQ", RPID: "example.org", UserHandle: "AQ", PrivateKey: "AQ"}
		r.Tags = []string{"symbolon:vault"}
	})))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(FormatSymbolon, data, fuzzOpts(nil))
		checkResult(t, r, err)
	})
}

// FuzzExportContainer fuzzes the encrypted container (EX-3): opening never panics, fails only with the errors of
// the package and accepts nothing but what the code's key sealed.
func FuzzExportContainer(f *testing.F) {
	doc := sampleDoc(f)
	f.Add(seal(f, doc, 64))
	f.Add(joinFrames(header(f, exportHeader{V: 2, Kind: ExportKind, Created: 1700000000}),
		sealRaw(f, 1700000000, 0, false, make([]byte, 16)), sealRaw(f, 1700000000, 1, true, []byte("{}"))))
	code := []byte(codeText(f, testCode))
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		err := OpenExport(bytes.NewReader(data), testCode, &out)
		if err != nil {
			var e Error
			if !errors.As(err, &e) {
				t.Fatalf("untyped error %v", err)
			}
		}
		r, err := Parse(FormatSymbolon, data, fuzzOpts(code))
		checkResult(t, r, err)
	})
}
