package importer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Tests of the own export (spec/05 EX-2, EX-3; spec/11 IE-23).

var testCode = crypto.Secret(append([]byte{0x01}, bytes.Repeat([]byte{0x5a}, crypto.CodeSize-1)...))

func codeText(t testing.TB, code crypto.Secret) string {
	t.Helper()
	s, err := crypto.FormatCode(code)
	noErr(t, err)
	return s
}

// seal encrypts doc, writing it in pieces of step bytes.
func seal(t testing.TB, doc []byte, step int) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewExportWriter(&buf, testCode, 1700000000)
	noErr(t, err)
	for rest := doc; len(rest) > 0; rest = rest[min(len(rest), step):] {
		n, err := w.Write(rest[:min(len(rest), step)])
		noErr(t, err)
		if n != min(len(rest), step) {
			t.Fatalf("wrote %d", n)
		}
	}
	noErr(t, w.Close())
	return buf.Bytes()
}

// splitFrames returns the frames of a container.
func splitFrames(t testing.TB, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(b) > 0 {
		n := binary.BigEndian.Uint32(b)
		out = append(out, b[4:4+n])
		b = b[4+n:]
	}
	return out
}

func joinFrames(fs ...[]byte) []byte {
	var out []byte
	for _, f := range fs {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

func open(b []byte, code crypto.Secret) ([]byte, error) {
	var out bytes.Buffer
	err := OpenExport(bytes.NewReader(b), code, &out)
	return out.Bytes(), err
}

func TestExportContainerRoundTrip(t *testing.T) {
	for _, c := range []struct{ size, step, chunks int }{
		{0, 1, 1}, {1, 1, 1}, {ExportChunk - 1, 4096, 1}, {ExportChunk, ExportChunk, 1}, {ExportChunk + 1, 3 << 19, 2},
		{2*ExportChunk + 5, 7 << 18, 3}, {3 * ExportChunk, 5 << 20, 3},
	} {
		doc := make([]byte, c.size)
		for i := range doc {
			doc[i] = byte(i * 7)
		}
		sealed := seal(t, doc, c.step)
		fs := splitFrames(t, sealed)
		if len(fs) != c.chunks+1 {
			t.Fatalf("size %d: %d frames", c.size, len(fs))
		}
		var h exportHeader
		noErr(t, cbor.Unmarshal(fs[0], &h))
		if h != (exportHeader{V: 2, Kind: ExportKind, Created: 1700000000}) {
			t.Fatalf("header %+v", h)
		}
		for i, f := range fs[1 : len(fs)-1] {
			if len(f) != ExportChunk+crypto.Overhead {
				t.Fatalf("size %d: chunk %d has %d bytes", c.size, i, len(f))
			}
		}
		got, err := open(sealed, testCode)
		noErr(t, err)
		if !bytes.Equal(got, doc) {
			t.Fatalf("size %d: round trip differs", c.size)
		}
		if !isContainer(sealed) {
			t.Fatal("not detected")
		}
	}
}

// failAfter fails every write after n successful ones.
type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n == 0 {
		return 0, io.ErrClosedPipe
	}
	f.n--
	return len(p), nil
}

// failOn fails the first write that equals match ("" matches any) and counts the writes after that failure.
type failOn struct {
	match  string
	failed bool
	after  int
}

func (f *failOn) Write(p []byte) (int, error) {
	if f.failed {
		f.after++
		return len(p), nil
	}
	if f.match == "" || string(p) == f.match {
		f.failed = true
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func TestExportWriterErrors(t *testing.T) {
	// nothing is written after the first failure
	once := &failOn{}
	x, err := NewExportWriter(once, testCode, 1)
	wantErr(t, err, io.ErrClosedPipe)
	_, _ = x.Write(make([]byte, 2*ExportChunk+1))
	wantErr(t, x.Close(), io.ErrClosedPipe)
	if once.after != 0 {
		t.Fatalf("%d writes after the failure", once.after)
	}
	_, err = NewExportWriter(&failAfter{}, testCode, 1)
	wantErr(t, err, io.ErrClosedPipe)
	w, err := NewExportWriter(&failAfter{n: 1}, testCode, 1)
	noErr(t, err)
	n, err := w.Write(make([]byte, ExportChunk+1)) // the first chunk is sealed and fails
	if n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(n, err)
	}
	if n, err := w.Write([]byte{1}); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("not sticky", n, err)
	}
	wantErr(t, w.Close(), io.ErrClosedPipe)
	// a failure in the final chunk shows at Close
	w, _ = NewExportWriter(&failAfter{n: 1}, testCode, 1)
	if n, err := w.Write([]byte("doc")); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	wantErr(t, w.Close(), io.ErrClosedPipe)
}

// sealRaw seals one chunk as a conforming writer would, or not.
func sealRaw(t testing.TB, created, i uint64, last bool, pt []byte) []byte {
	t.Helper()
	s, err := crypto.CAEADSeal(exportKey(testCode), exportLabel, chunkAD(created, i, last), pt)
	noErr(t, err)
	return s
}

func header(t testing.TB, h any) []byte {
	t.Helper()
	b, err := cbor.Marshal(h)
	noErr(t, err)
	return b
}

func TestOpenExportTampered(t *testing.T) {
	doc := bytes.Repeat([]byte("x"), 3*ExportChunk+10)
	sealed := seal(t, doc, ExportChunk)
	fs := splitFrames(t, sealed) // header and four chunks
	var ob bytes.Buffer          // the same document under another code (every export has a fresh one)
	ow, _ := NewExportWriter(&ob, crypto.GenerateCode(), 1700000000)
	_, _ = ow.Write(doc)
	noErr(t, ow.Close())
	other := splitFrames(t, ob.Bytes())
	hdr := fs[0]
	flip := func(b []byte, i int) []byte { c := bytes.Clone(b); c[i] ^= 1; return c }
	wrongCode := crypto.Secret(bytes.Repeat([]byte{0x01}, crypto.CodeSize))
	cases := []struct {
		name string
		file []byte
		code crypto.Secret
		want error
	}{
		{"wrong code", sealed, wrongCode, ErrPassword},
		{"empty", nil, testCode, ErrFormat},
		{"short header", hdr[:3], testCode, ErrFormat},
		{"header frame too large", joinFrames(make([]byte, maxExportHeader+1)), testCode, ErrFormat},
		{"header not cbor", joinFrames([]byte{0xff}), testCode, ErrFormat},
		{"header unknown key", joinFrames(header(t, struct {
			V    uint64 `cbor:"v"`
			Kind string `cbor:"kind"`
			X    uint64 `cbor:"x"`
		}{2, ExportKind, 1})), testCode, ErrFormat},
		{"header unknown key after the known ones", joinFrames(header(t, struct {
			V       uint64 `cbor:"v"`
			Kind    string `cbor:"kind"`
			Created uint64 `cbor:"created"`
			Later   uint64 `cbor:"unknown-key"`
		}{2, ExportKind, 1700000000, 1}), fs[1], fs[2], fs[3], fs[4]), testCode, ErrFormat},
		{"other kind", joinFrames(header(t, exportHeader{V: 2, Kind: "other"})), testCode, ErrFormat},
		{"version 1", joinFrames(header(t, exportHeader{V: 1, Kind: ExportKind})), testCode, ErrUnsupported},
		{"version 3", joinFrames(header(t, exportHeader{V: 3, Kind: ExportKind}), fs[1]), testCode, ErrUnsupported},
		{"header only", joinFrames(hdr), testCode, ErrFormat},
		{"changed created", joinFrames(header(t, exportHeader{V: 2, Kind: ExportKind, Created: 5}), fs[1], fs[2], fs[3], fs[4]), testCode, ErrPassword},
		{"dropped last chunk", joinFrames(fs[:4]...), testCode, ErrFormat},
		{"only the first chunk", joinFrames(fs[:2]...), testCode, ErrPassword},
		{"appended chunk", joinFrames(append(fs, fs[4])...), testCode, ErrFormat},
		{"swapped chunks", joinFrames(hdr, fs[1], fs[3], fs[2], fs[4]), testCode, ErrFormat},
		{"chunk of another export", joinFrames(hdr, fs[1], other[2], fs[3], fs[4]), testCode, ErrFormat},
		{"modified chunk", joinFrames(hdr, fs[1], flip(fs[2], 100), fs[3], fs[4]), testCode, ErrFormat},
		{"truncated frame", sealed[:len(sealed)-1], testCode, ErrFormat},
		{"trailing bytes", append(bytes.Clone(sealed), 0, 0), testCode, ErrFormat},
		{"frame too large", joinFrames(hdr, fs[1], make([]byte, maxExportFrame+1)), testCode, ErrTooLarge},
		{"short non-final chunk", joinFrames(hdr, sealRaw(t, 1700000000, 0, false, []byte("x")), sealRaw(t, 1700000000, 1, true, nil)), testCode, ErrFormat},
	}
	for _, c := range cases {
		if _, err := open(c.file, c.code); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// a full chunk of exactly 1 MiB that is not the last one is accepted
	ok := joinFrames(hdr, sealRaw(t, 1700000000, 0, false, make([]byte, ExportChunk)), sealRaw(t, 1700000000, 1, true, nil))
	if got, err := open(ok, testCode); err != nil || len(got) != ExportChunk {
		t.Fatal(len(got), err)
	}
	// the output's error is returned as is
	wantErr(t, OpenExport(bytes.NewReader(sealed), testCode, &failAfter{}), io.ErrClosedPipe)
	if isContainer([]byte("{}")) {
		t.Fatal("JSON detected as a container")
	}
	noErr(t, CheckExport(bytes.NewReader(sealed)))
	wantErr(t, CheckExport(bytes.NewReader(joinFrames(header(t, exportHeader{V: 1, Kind: ExportKind})))), ErrUnsupported)
	wantErr(t, CheckExport(bytes.NewReader([]byte("{}"))), ErrFormat)
}

// Document.

type attSrc struct {
	data []byte
	err  error
}

func (a attSrc) content(w io.Writer) error {
	if _, err := w.Write(a.data); err != nil {
		return err
	}
	return a.err
}

func sampleDoc(t testing.TB) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := NewSymWriter(&buf, SymHeader{Created: "2026-12-02T00:00:00Z", Server: "https://example.org",
		Account: SymAccount{ID: "aa", Handle: "alice", Fingerprint: "fp"}})
	w.Vault("01", vaultPersonal, "personal")
	it := SymItem{ID: "i1", SymRevision: SymRevision{Rev: 3, Type: items.TypeLogin, Title: "mail",
		Fields: []SymField{{Kind: items.KindPassword, Value: "pw3"}}, Notes: "n",
		Attachments: []SymAttachment{{ID: "a1", Name: "a.txt", MediaType: "text/plain", Length: 5,
			Content: attSrc{data: []byte("hello")}.content}}},
		History: []SymRevision{{Rev: 2, Type: items.TypeLogin, Title: "mail", Attachments: []SymAttachment{
			{ID: "a1", Name: "a.txt", MediaType: "text/plain", Length: 5},
			{ID: "a0", Name: "old.txt", MediaType: "text/plain", Length: 3, Content: attSrc{data: []byte("old")}.content}}},
			{Rev: 1, Type: SymUnsupported}},
		HistoryEnd: HistoryWithheld}
	w.Item(&it)
	w.Item(&SymItem{ID: "i2", SymRevision: SymRevision{Rev: 1, Type: items.TypeNote, Title: "n2"}})
	w.Vault("02", "shared", "team")
	w.Item(&SymItem{ID: "i3", SymRevision: SymRevision{Rev: 1, Type: items.TypeFile, Title: "scan",
		Attachments: []SymAttachment{{ID: "a3", Name: "s.pdf", MediaType: "application/pdf", Length: 4,
			Data: b64url.EncodeToString([]byte("%PDF"))}}}})
	w.Vault("03", "shared", "empty")
	noErr(t, w.Close(json.RawMessage(`{"format":"symbolon-server-export"}`)))
	return buf.Bytes()
}

func TestSymWriter(t *testing.T) {
	doc := sampleDoc(t)
	if !symJSONStart.Match(doc) {
		t.Fatalf("format is not the first key: %.40s", doc)
	}
	d, err := decodeSym(doc)
	noErr(t, err)
	if d.Account.Handle != "alice" || d.Version != 2 || len(d.Vaults) != 3 || len(d.Vaults[0].Items) != 2 ||
		len(d.Vaults[2].Items) != 0 || string(d.ServerData) != `{"format":"symbolon-server-export"}` {
		t.Fatalf("%+v", d)
	}
	it := d.Vaults[0].Items[0]
	if it.Attachments[0].Data != "aGVsbG8" || it.History[0].Attachments[0].Data != "" ||
		it.History[0].Attachments[1].Data != "b2xk" || it.History[1].Type != SymUnsupported ||
		it.HistoryEnd != HistoryWithheld || it.Notes != "n" {
		t.Fatalf("%+v", it)
	}
	if d.Vaults[1].Items[0].Attachments[0].Data != "JVBERg" {
		t.Fatal("data written as given")
	}
	// keys without a value are left out; attachments are written once per revision
	for key, n := range map[string]int{`"history":[]`: 0, `"history_end"`: 1, `"history"`: 1, `"attachments":[]`: 0,
		`"attachments"`: 3, `"data"`: 3} {
		if c := bytes.Count(doc, []byte(key)); c != n {
			t.Errorf("%s %d times, want %d", key, c, n)
		}
	}
	// no vault, no server data
	var buf bytes.Buffer
	noErr(t, NewSymWriter(&buf, SymHeader{}).Close(nil))
	if d, err := decodeSym(buf.Bytes()); err != nil || len(d.Vaults) != 0 || string(d.ServerData) != "null" {
		t.Fatalf("%s %v", buf.Bytes(), err)
	}
}

// countWrites counts the writes of a document.
type countWrites struct{ n int }

func (c *countWrites) Write(p []byte) (int, error) { c.n++; return len(p), nil }

func TestSymWriterErrors(t *testing.T) {
	writeDoc := func(w io.Writer, src attSrc, length uint64) error {
		s := NewSymWriter(w, SymHeader{})
		s.Vault("01", vaultPersonal, "p")
		calls := 0
		s.Item(&SymItem{ID: "i", SymRevision: SymRevision{Rev: 1, Type: items.TypeNote, Attachments: []SymAttachment{
			{ID: "a", Name: "a", MediaType: "b", Length: length, Content: func(w io.Writer) error {
				calls++
				return src.content(w)
			}}}}, HistoryEnd: HistoryWindow})
		s.Vault("02", "shared", "q")
		err := s.Close(nil)
		if calls > 1 {
			t.Fatal("content called twice")
		}
		return err
	}
	var c countWrites
	noErr(t, writeDoc(&c, attSrc{data: []byte("abc")}, 3))
	for n := range c.n {
		if err := writeDoc(&failAfter{n: n}, attSrc{data: []byte("abc")}, 3); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("failure at write %d: %v", n, err)
		}
	}
	boom := errors.New("boom")
	wantErr(t, writeDoc(io.Discard, attSrc{data: []byte("ab"), err: boom}, 2), boom)
	wantErr(t, writeDoc(io.Discard, attSrc{data: []byte("ab")}, 3), ErrFormat)
	wantErr(t, writeDoc(io.Discard, attSrc{data: []byte("abcd")}, 3), ErrFormat)
	// a write error reaches the content (so that a download stops) and nothing is written after it
	once := &failOn{match: "YWJj"}
	s0 := NewSymWriter(once, SymHeader{})
	saw := 0
	s0.Item(&SymItem{SymRevision: SymRevision{Attachments: []SymAttachment{{Length: 6, Content: func(w io.Writer) error {
		for range 2 {
			if _, err := w.Write([]byte("abc")); err != nil {
				saw++
			}
		}
		return nil
	}}}}})
	wantErr(t, s0.Close(nil), io.ErrClosedPipe)
	if saw != 2 || once.after != 0 {
		t.Fatalf("content saw %d errors, %d writes after the failure", saw, once.after)
	}
	once = &failOn{}
	wantErr(t, writeDoc(once, attSrc{data: []byte("abc")}, 3), io.ErrClosedPipe)
	if once.after != 0 {
		t.Fatalf("%d writes after the failure", once.after)
	}
	// after a failure no content is fetched
	s := NewSymWriter(&failAfter{}, SymHeader{})
	s.Item(&SymItem{SymRevision: SymRevision{Attachments: []SymAttachment{{Content: func(io.Writer) error {
		t.Fatal("content after an error")
		return nil
	}}}}})
	wantErr(t, s.Close(nil), io.ErrClosedPipe)
	// the error of the encoder's final write is recorded
	s = NewSymWriter(io.Discard, SymHeader{})
	s.w = &failAfter{n: 1}
	s.raw("x")
	s.content(&SymAttachment{Length: 1, Content: func(w io.Writer) error { _, err := w.Write([]byte{1}); return err }})
	wantErr(t, s.err, io.ErrClosedPipe)
}

func TestSymRevisionOf(t *testing.T) {
	if r := SymRevisionOf(4, nil); !reflect.DeepEqual(r, SymRevision{Rev: 4, Type: SymUnsupported}) {
		t.Fatalf("%+v", r)
	}
	ssh, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	p := &items.Plain{Type: items.TypeSSHKey, Title: "t", URLs: []string{"u"}, Notes: "n", Tags: []string{"g"},
		Trashed: 7, PwChanged: 8, SignIn: []items.SignIn{{Kind: items.SignInPush, Where: "p"}, {Kind: items.SignInCodes}}, Fields: []items.Field{{Kind: items.KindText, Label: "l", Value: "v"}},
		TOTP:        &items.TOTP{Secret: []byte("12345678901234567890"), Algorithm: "SHA256", Digits: 8, Period: 60, Issuer: "i", Account: "a"},
		Passkey:     &items.Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, UserName: "u", PrivateKey: []byte{0xff}, Counter: 3, DeviceBound: true},
		Attachments: []items.AttachmentRef{{ID: items.ID{0xab}, Name: "a.txt", MediaType: "text/plain", Length: 5, Key: []byte("secret")}},
		SSH:         &items.SSHRules{Confirm: true, Hosts: []items.SSHHostRule{{Key: ssh.PublicBlob(), CA: true}}, Namespaces: []string{"git"}},
		Agent: &items.AgentRecord{ID: items.ID{0xcd}, Kid: []byte{9}, Expires: 9, Secrets: []items.AgentSecret{{Handle: "h",
			Item: items.ID{0xef}, Field: "f", Hosts: []string{"example.org"}, Plain: true, Window: 60}}}}
	r := SymRevisionOf(5, p)
	want := SymRevision{Rev: 5, Type: items.TypeSSHKey, Title: "t", URLs: []string{"u"}, Notes: "n", Tags: []string{"g"},
		Trashed: 7, PwChanged: 8, SignIn: []SymSignIn{{Kind: "push", Where: "p"}, {Kind: "codes"}}, Fields: []SymField{{Kind: items.KindText, Label: "l", Value: "v"}},
		TOTP:        &SymTOTP{Secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Algorithm: "SHA256", Digits: 8, Period: 60, Issuer: "i", Account: "a"}, // gitleaks:allow (base32 of the RFC 6238 test secret)
		Passkey:     &SymPasskey{CredentialID: "AQ", RPID: "example.org", UserHandle: "Ag", UserName: "u", PrivateKey: "_w", Counter: 3, DeviceBound: true},
		Attachments: []SymAttachment{{ID: "ab000000000000000000000000000000", Name: "a.txt", MediaType: "text/plain", Length: 5}},
		SSH:         &SymSSH{Confirm: true, Hosts: []SymSSHHost{{Key: b64url.EncodeToString(ssh.PublicBlob()), CA: true}}, Namespaces: []string{"git"}},
		Agent: &SymAgent{ID: "cd000000000000000000000000000000", Kid: "CQ", Expires: 9, Secrets: []SymAgentSecret{{Handle: "h",
			Item: "ef000000000000000000000000000000", Field: "f", Hosts: []string{"example.org"}, Plain: true, Window: 60}}}}
	if !reflect.DeepEqual(r, want) {
		t.Fatalf("%+v\n%+v", r, want)
	}
	b, _ := json.Marshal(r)
	if bytes.Contains(b, []byte("c2VjcmV0")) {
		t.Fatal("attachment key exported")
	}
	var read SymRevision // through the JSON of the file
	if err := json.Unmarshal(b, &read); err != nil || !reflect.DeepEqual(read, want) {
		t.Fatalf("%v %+v", err, read)
	}
	back, ok := read.plain()
	if !ok || !reflect.DeepEqual(back.SSH, p.SSH) || !reflect.DeepEqual(back.TOTP, p.TOTP) ||
		!reflect.DeepEqual(back.Passkey, p.Passkey) || !reflect.DeepEqual(back.SignIn, p.SignIn) || back.Trashed != 0 || back.PwChanged != 0 || back.Agent != nil {
		t.Fatalf("%+v", back)
	}
	if r := SymRevisionOf(1, &items.Plain{Type: items.TypeNote}); !reflect.DeepEqual(r, SymRevision{Rev: 1, Type: items.TypeNote}) {
		t.Fatalf("%+v", r)
	}
	if r := SymRevisionOf(1, &items.Plain{Type: items.TypeAgent, Agent: &items.AgentRecord{}}); r.Agent.Secrets == nil {
		t.Fatal("secrets must be a list")
	}
}

// Import.

func symOpts(code string) *Options {
	return &Options{Password: []byte(code), UsePassword: code != "", KDF: DefaultKDFLimits}
}

func TestParseSymbolon(t *testing.T) {
	doc := sampleDoc(t)
	r := mustParse(t, FormatAuto, doc, symOpts(""))
	if len(r.Items) != 3 || len(r.Skips) != 0 {
		t.Fatalf("%d items, skips %+v", len(r.Items), r.Skips)
	}
	mail := byTitle(t, r, "mail")
	want := &items.Plain{Type: items.TypeLogin, Title: "mail", Fields: []items.Field{{Kind: items.KindPassword, Value: "pw3"}}, Notes: "n"}
	if !reflect.DeepEqual(mail.Plain, want) || len(mail.Attachments) != 1 ||
		!reflect.DeepEqual(mail.Attachments[0], Attachment{Name: "a.txt", MediaType: "text/plain", Data: []byte("hello")}) {
		t.Fatalf("%+v %+v", mail.Plain, mail.Attachments)
	}
	if n := byTitle(t, r, "n2"); len(n.Plain.Tags) != 0 || n.Plain.Notes != "" {
		t.Fatalf("personal vault item %+v", n.Plain)
	}
	scan := byTitle(t, r, "scan")
	if scan.Plain.Type != items.TypeFile || !reflect.DeepEqual(scan.Plain.Tags, []string{"team"}) ||
		string(scan.Attachments[0].Data) != "%PDF" || scan.Attachments[0].MediaType != "application/pdf" {
		t.Fatalf("%+v", scan)
	}
	// every item is valid for the parent
	checkResult(t, r, nil)

	// the same document in the container
	sealed := seal(t, doc, 1000)
	if Detect(sealed) != FormatSymbolon {
		t.Fatal("container not detected")
	}
	_, err := Parse(FormatAuto, sealed, symOpts(""))
	wantErr(t, err, ErrNeedPassword)
	_, err = Parse(FormatSymbolon, sealed, symOpts("not a code"))
	wantErr(t, err, ErrPassword)
	_, err = Parse(FormatSymbolon, sealed, symOpts(codeText(t, crypto.GenerateCode())))
	wantErr(t, err, ErrPassword)
	_, err = Parse(FormatSymbolon, sealed[:len(sealed)-1], symOpts(codeText(t, testCode)))
	wantErr(t, err, ErrFormat)
	got := mustParse(t, FormatSymbolon, sealed, symOpts(strings.ToLower(codeText(t, testCode))))
	if !reflect.DeepEqual(got.Items, r.Items) {
		t.Fatal("container and plaintext differ")
	}
}

// docWith returns a document with one vault of the given kind and items.
func docWith(t testing.TB, kind, name string, its ...SymItem) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := NewSymWriter(&buf, SymHeader{})
	w.Vault("01", kind, name)
	for i := range its {
		w.Item(&its[i])
	}
	noErr(t, w.Close(nil))
	return buf.Bytes()
}

func rev(typ, title string, f func(*SymRevision)) SymItem {
	r := SymRevision{Rev: 1, Type: typ, Title: title}
	if f != nil {
		f(&r)
	}
	return SymItem{ID: "x", SymRevision: r}
}

func TestSymbolonSkips(t *testing.T) {
	ssh, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	att := func(data string, length uint64) func(*SymRevision) {
		return func(r *SymRevision) {
			r.Attachments = []SymAttachment{{ID: "a", Name: "a", MediaType: "text/plain", Length: length, Data: data}}
		}
	}
	cases := []struct {
		item SymItem
		code string
	}{
		{rev(SymUnsupported, "u", nil), SkipType},
		{rev(items.TypeAgent, "agent", nil), SkipAgent},
		{rev(items.TypeNote, "binned", func(r *SymRevision) { r.Trashed = 9 }), SkipTrash},
		{rev(items.TypeNote, "record", func(r *SymRevision) { r.Tags = []string{"symbolon:contact"} }), SkipReserved},
		{rev(items.TypeLogin, "totp", func(r *SymRevision) { r.TOTP = &SymTOTP{Secret: "1"} }), SkipInvalid},
		{rev(items.TypeLogin, "cred", func(r *SymRevision) {
			r.Passkey = &SymPasskey{CredentialID: "!", UserHandle: "AQ", PrivateKey: "AQ"}
		}), SkipInvalid},
		{rev(items.TypeLogin, "handle", func(r *SymRevision) {
			r.Passkey = &SymPasskey{CredentialID: "AQ", UserHandle: "!", PrivateKey: "AQ"}
		}), SkipInvalid},
		{rev(items.TypeLogin, "pk", func(r *SymRevision) {
			r.Passkey = &SymPasskey{CredentialID: "AQ", UserHandle: "AQ", PrivateKey: "!"}
		}), SkipInvalid},
		{rev(items.TypeSSHKey, "host", func(r *SymRevision) { r.SSH = &SymSSH{Hosts: []SymSSHHost{{Key: "!"}}} }), SkipInvalid},
		{rev(items.TypeNote, "bad data", att("!", 1)), SkipInvalid},
		{rev(items.TypeNote, "short data", att("AQ", 2)), SkipInvalid},
		{rev(items.TypeNote, "no data", att("", 2)), SkipInvalid},
		{rev(items.TypeNote, "bad tail", att("AQAB!", 3)), SkipInvalid},
		{rev(items.TypeNote, "long data", att("AQID", 2)), SkipInvalid},
		{rev(items.TypeNote, "", nil), SkipEmpty},
		{rev(items.TypeFile, "no file", nil), SkipInvalid},
		{rev(items.TypeNote, strings.Repeat("t", items.MaxPlain), nil), SkipLimits},
		{rev(items.TypeSSHKey, "key", func(r *SymRevision) {
			r.Fields = []SymField{{Kind: items.KindSSHPrivateKey, Value: "not a key"}}
		}), SkipSSHKey},
	}
	for _, c := range cases {
		r := mustParse(t, FormatSymbolon, docWith(t, vaultPersonal, "p", c.item), nil)
		if len(r.Items) != 0 || len(r.Skips) != 1 || r.Skips[0].Code != c.code || r.Skips[0].Partial {
			t.Errorf("%q: items %d, skips %+v", c.item.Title, len(r.Items), r.Skips)
		}
	}
	// what imports: an empty attachment, SSH rules, a vault name as a tag (cut to its last component when long)
	ok := []SymItem{
		rev(items.TypeNote, "empty file", att("", 0)),
		rev(items.TypeSSHKey, "rules", func(r *SymRevision) {
			r.Fields = []SymField{{Kind: items.KindSSHPrivateKey, Value: ssh.MarshalOpenSSH("", nil)}}
			r.SSH = &SymSSH{Confirm: true, Hosts: []SymSSHHost{{Key: b64url.EncodeToString(ssh.PublicBlob())}}}
		}),
	}
	r := mustParse(t, FormatSymbolon, docWith(t, "shared", strings.Repeat("v", items.MaxTag)+"/infra", ok...), nil)
	if len(r.Items) != 2 || len(r.Items[0].Attachments) != 1 || len(r.Items[0].Attachments[0].Data) != 0 ||
		!r.Items[1].Plain.SSH.Confirm || !reflect.DeepEqual(r.Items[1].Plain.Tags, []string{"infra"}) {
		t.Fatalf("%+v %+v", r.Items, r.Skips)
	}
	// attachments over the limits are reported, the item is imported
	many := rev(items.TypeNote, "many", func(r *SymRevision) {
		for range items.MaxAttachments + 1 {
			r.Attachments = append(r.Attachments, SymAttachment{ID: "a", Name: "a", MediaType: "b", Data: "AQ", Length: 1})
		}
	})
	r = mustParse(t, FormatSymbolon, docWith(t, vaultPersonal, "p", many), nil)
	if len(r.Items) != 1 || len(r.Items[0].Attachments) != items.MaxAttachments || !hasNote(r.Skips, "many", SkipAttachment) {
		t.Fatalf("%+v", r.Skips)
	}
	// a full result is too large
	big := make([]SymItem, 0, MaxItems+1)
	for range MaxItems + 1 {
		big = append(big, rev(SymUnsupported, "", nil))
	}
	_, err := Parse(FormatSymbolon, docWith(t, vaultPersonal, "p", big...), nil)
	wantErr(t, err, ErrTooLarge)
}

func TestSymbolonHostile(t *testing.T) {
	good := string(docWith(t, vaultPersonal, "p"))
	cases := []struct {
		name, doc string
		want      error
	}{
		{"nesting", `{"format":"symbolon-export","x":` + strings.Repeat("[", MaxNesting+1), ErrTooLarge},
		{"not json", `{"format":`, ErrFormat},
		{"other format", `{"format":"other","version":2}`, ErrFormat},
		{"version 1", `{"format":"symbolon-export","version":1}`, ErrUnsupported},
		{"version 3", `{"format":"symbolon-export","version":3,"future":true}`, ErrUnsupported},
		{"unknown key", strings.Replace(good, `"vaults"`, `"extra":1,"vaults"`, 1), ErrFormat},
		{"unknown item key", `{"format":"symbolon-export","version":2,"vaults":[{"items":[{"rev":1,"x":2}]}]}`, ErrFormat},
		{"trailing data", good + "{}", ErrFormat},
		{"wrong type", `{"format":"symbolon-export","version":2,"vaults":{}}`, ErrFormat},
	}
	for _, c := range cases {
		if _, err := Parse(FormatSymbolon, []byte(c.doc), nil); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestDetectSymbolon(t *testing.T) {
	for doc, want := range map[string]string{
		"\ufeff { \"format\" : \"symbolon-export\", \"version\": 2}": FormatSymbolon,
		`{"version": 2, "format": "symbolon-export"}`:                FormatBitwarden,
		`{"format": "symbolon-server-export"}`:                       FormatBitwarden,
		string(joinFrames([]byte{0xff})):                             FormatCSV,
	} {
		if got := Detect([]byte(doc)); got != want {
			t.Errorf("%q: %s, want %s", doc, got, want)
		}
	}
}

func TestValidateGrantsAndRecords(t *testing.T) {
	enc := func(p *items.Plain) []byte { b, _ := cbor.Marshal(p); return b }
	agent := &items.Plain{Type: items.TypeAgent, Title: "bot", Agent: &items.AgentRecord{ID: items.ID{1},
		Kid: make([]byte, 32), Secrets: []items.AgentSecret{{Handle: "db", Item: items.ID{2}, Hosts: []string{"example.org"}}}}}
	if _, err := items.ParsePlain(enc(agent)); err != nil {
		t.Fatal(err)
	}
	if _, code := Validate(enc(agent), false, nil); code != SkipAgent {
		t.Fatal(code)
	}
	for _, tag := range []string{"symbolon:vault", "symbolon:contact", "symbolon:"} {
		if _, code := Validate(enc(&items.Plain{Type: items.TypeNote, Title: "r", Tags: []string{"a", tag}}), false, nil); code != SkipReserved {
			t.Fatal(tag, code)
		}
	}
	if _, code := Validate(enc(&items.Plain{Type: items.TypeNote, Title: "r", Tags: []string{"symbolon", "x:symbolon:"}}), false, nil); code != "" {
		t.Fatal(code)
	}
	// a CSV with a reserved tag column is skipped by the worker as well
	r := mustParse(t, FormatCSV, []byte("title,tags\ncontact,symbolon:contact\n"), opts(""))
	if len(r.Items) != 0 || !hasNote(r.Skips, "contact", SkipReserved) {
		t.Fatalf("%+v", r.Skips)
	}
}
