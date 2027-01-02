package importer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Tests that kill surviving mutants of the full mutation run of 2026-11-25 (docs/mutation-equivalents.md). Where a
// later check would refuse the same defect with the same error, the input is chosen so that the later check reports
// something else (a KDF to confirm, an unsupported inner stream) or would accept it.

// TestKDBX3HeaderBeforeKDF: a malformed KDBX 3.1 header (truncated, a repeated field, a cipher id or compression flag
// of the wrong size) is refused before the KDF is offered for confirmation.
func TestKDBX3HeaderBeforeKDF(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg=="})
	cases := map[string]func([]byte) []byte{
		"truncated":      func(b []byte) []byte { return append(b, kdbxComment3, 0xff, 0xff) },
		"repeated field": func(b []byte) []byte { return append(b, field3(kdbxComment3, []byte("again"))...) },
		"cipher of 17 bytes": func(b []byte) []byte {
			return setField(b, 3, kdbxCipher, append(crypto.KDBXCipherAES256[:], 0))
		},
		"compression of 5 bytes": func(b []byte) []byte { return setField(b, 3, kdbxCompression, []byte{0, 0, 0, 0, 0}) },
	}
	o := opts("pw")
	o.KDF.AESRounds = 1
	for name, edit := range cases {
		s := defaultSpec()
		s.major, s.cipher, s.rounds, s.xml, s.edit = 3, crypto.KDBXCipherAES256, 2, doc, edited("header", edit)
		_, err := Parse(FormatKDBX, s.write(t), o)
		var need *NeedKDF
		if !errors.Is(err, ErrFormat) || errors.As(err, &need) {
			t.Fatalf("%s: %v, want ErrFormat before the KDF", name, err)
		}
	}
	s := defaultSpec()
	s.major, s.cipher, s.rounds, s.xml = 3, crypto.KDBXCipherAES256, 2, doc
	var need *NeedKDF
	if _, err := Parse(FormatKDBX, s.write(t), o); !errors.As(err, &need) {
		t.Fatal("control: the KDF needs confirmation", err)
	}
}

// TestKDBX3BlockStreamFirst: a damaged hashed block stream of KDBX 3.1 is ErrFormat even when the inner stream id that
// is read after it is unsupported.
func TestKDBX3BlockStreamFirst(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "x"}}}}})
	v3 := func(plain func([]byte) []byte) *kdbxSpec {
		s := defaultSpec()
		s.major, s.cipher, s.rounds, s.xml, s.compress, s.blockSize = 3, crypto.KDBXCipherAES256, 1, doc, false, 64
		s.edit = func(stage string, b []byte) []byte {
			switch stage {
			case "header":
				return setField(b, 3, kdbxStreamID3, u32le(99))
			case "plain":
				return plain(b)
			}
			return b
		}
		return s
	}
	_, err := Parse(FormatKDBX, v3(func(b []byte) []byte { return b }).write(t), opts("pw"))
	wantErr(t, err, ErrUnsupported) // control: an intact stream reaches the stream id
	for name, plain := range map[string]func([]byte) []byte{
		"forged block":    func(b []byte) []byte { b[32+40] ^= 1; return b },
		"no terminator":   func(b []byte) []byte { return b[:len(b)-40] },
		"wrong 2nd index": func(b []byte) []byte { b[32+40+64] = 0; return b },
	} {
		_, err := Parse(FormatKDBX, v3(plain).write(t), opts("pw"))
		if !errors.Is(err, ErrFormat) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// hashedBlock encodes one block of a KDBX 3.1 hashed block stream.
func hashedBlock(index uint32, data []byte, sum []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, index)
	b = append(b, sum...)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	return append(b, data...)
}

// TestBlockStreams: the block stream readers report every defect as ErrFormat and return no data.
func TestBlockStreams(t *testing.T) {
	data := []byte("block data")
	sum := crypto.Hash(data)
	good := append(hashedBlock(0, data, sum[:]), hashedBlock(1, nil, make([]byte, 32))...)
	if got, err := hashedBlocks(good); err != nil || !bytes.Equal(got, data) {
		t.Fatal("control", got, err)
	}
	forged := bytes.Clone(sum[:])
	forged[0] ^= 1
	for name, b := range map[string][]byte{
		"truncated terminator": good[:len(good)-1],
		"wrong index":          append(hashedBlock(0, data, sum[:]), hashedBlock(2, nil, make([]byte, 32))...),
		"wrong hash":           append(hashedBlock(0, data, forged), hashedBlock(1, nil, make([]byte, 32))...),
	} {
		if got, err := hashedBlocks(b); !errors.Is(err, ErrFormat) || got != nil {
			t.Fatalf("hashed blocks, %s: %q, %v", name, got, err)
		}
	}

	base := crypto.Secret(bytes.Repeat([]byte{3}, 64))
	hmacBlock := func(index uint64, data []byte) []byte {
		b := crypto.KDBXBlockMAC(base, index, data)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
		return append(b, data...)
	}
	stream := append(hmacBlock(0, data), hmacBlock(1, nil)...)
	if got, err := hmacBlocks(&kdbxReader{b: stream}, base); err != nil || !bytes.Equal(got, data) {
		t.Fatal("control", got, err)
	}
	stream[len(stream)-5] ^= 1 // the MAC of the terminator
	if got, err := hmacBlocks(&kdbxReader{b: stream}, base); !errors.Is(err, ErrFormat) || got != nil {
		t.Fatalf("hmac blocks, forged terminator: %q, %v", got, err)
	}

	z := gz(t, []byte("payload"))
	z[len(z)-5] ^= 1 // the CRC
	if got, err := gunzip(z, 100); !errors.Is(err, ErrFormat) || got != nil {
		t.Fatalf("gunzip, wrong CRC: %q, %v", got, err)
	}
}

// TestKDBXInnerHeaderOverlong: an inner header field whose length runs past the payload is ErrFormat, even when the
// bytes after the length read as the end of the header and a valid document.
func TestKDBXInnerHeaderOverlong(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "x"}}}}})
	s := defaultSpec()
	s.xml = doc
	s.edit = edited("inner", func(b []byte) []byte {
		inner := field4(innerStreamID, u32le(s.stream))
		inner = append(inner, innerStreamKey, 0xff, 0xff, 0xff, 0x7f) // 2³¹ − 1 bytes of key
		return append(inner, field4(kdbxEnd, nil)...)
	})
	_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
	wantErr(t, err, ErrFormat)
}

// TestKDBXUnknownEntryElement: only String elements of an entry become fields, and only Binary elements attachments;
// an unknown element with the same children is ignored.
func TestKDBXUnknownEntryElement(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "E"}}}}})
	doc = strings.Replace(doc, "</Entry>", "<Additional><Key>Z</Key><Value>W</Value></Additional>"+
		"<Unknown><Key>X</Key><Value>Y</Value></Unknown></Entry>", 1) // names before and after String and Binary
	s := defaultSpec()
	s.xml = doc
	r := mustParse(t, FormatKDBX, s.write(t), opts("pw"))
	if p := byTitle(t, r, "E").Plain; len(p.Fields) != 0 {
		t.Fatalf("fields from an unknown element: %+v", p.Fields)
	}
}

// TestStreamTruncatedZeroByte: a stream that ends one byte early is refused even when the missing byte is a zero
// (here the last byte of the end record's count 256).
func TestStreamTruncatedZeroByte(t *testing.T) {
	var buf bytes.Buffer
	sw := &streamWriter{w: &buf}
	sw.put(record{K: recIsolation, Code: "test"})
	for range 256 {
		sw.put(record{K: recItem}) // invalid items: skips that count toward the end record's n
	}
	sw.put(record{K: recEnd, N: 256})
	noErr(t, sw.err)
	full := buf.Bytes()
	if full[len(full)-1] != 0 {
		t.Fatal("test bug: the stream does not end with a zero byte")
	}
	if _, err := ReadStream(bytes.NewReader(full), DefaultStreamLimits); err != nil {
		t.Fatal("control", err)
	}
	_, err := ReadStream(bytes.NewReader(full[:len(full)-1]), DefaultStreamLimits)
	wantErr(t, err, ErrStream)
}

// TestExportOmitsAbsent: the CXF export writes no empty values for absent fields, no person name without a name,
// and no passkey with a signature counter.
func TestExportOmitsAbsent(t *testing.T) {
	f := func(kind, value string) items.Field { return items.Field{Kind: kind, Value: value} }
	pk := passkeyFixture(t)
	vaults := []ExportVault{{ID: []byte{1}, Name: "V", Items: []ExportItem{
		{ID: []byte{1}, Plain: &items.Plain{Type: items.TypeAPIKey, Title: "Key only",
			Fields: []items.Field{f(items.KindAPIKey, "k")}}},
		{ID: []byte{2}, Plain: &items.Plain{Type: items.TypeIdentity, Title: "Given only",
			Fields: []items.Field{f(items.KindGivenName, "G")}}},
		{ID: []byte{3}, Plain: &items.Plain{Type: items.TypeIdentity, Title: "Address only",
			Fields: []items.Field{f(items.KindAddress, "Street 1")}}},
		{ID: []byte{4}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Counter", Passkey: &items.Passkey{
			CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, PrivateKey: pk, Counter: 4, DeviceBound: true}}},
		{ID: []byte{5}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Bound", Passkey: &items.Passkey{
			CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, PrivateKey: pk, DeviceBound: true}}},
	}}}
	doc, notes := ExportCXF(ExportAccount{ID: []byte{9}, Handle: "h"}, vaults, 7)
	if len(notes) != 2 || notes[0].Code != OmitPasskey || notes[1] != (Note{Title: "Bound", Code: OmitPasskey, Partial: true}) {
		t.Fatalf("notes %+v", notes)
	}
	var h struct {
		Accounts []struct {
			Items []struct {
				Title       string           `json:"title"`
				Credentials []map[string]any `json:"credentials"`
			} `json:"items"`
		} `json:"accounts"`
	}
	noErr(t, json.Unmarshal(doc, &h))
	want := map[string][]string{
		"Key only":     {"type,key"},
		"Given only":   {"type,given"},
		"Address only": {"type,streetAddress"},
		"Counter":      nil,
	}
	for _, it := range h.Accounts[0].Items {
		var got []string
		for _, c := range it.Credentials {
			keys := []string{"type"}
			for k := range c {
				if k != "type" {
					keys = append(keys, k)
				}
			}
			got = append(got, strings.Join(keys, ","))
		}
		if strings.Join(got, ";") != strings.Join(want[it.Title], ";") {
			t.Errorf("%s: credentials %v, want %v", it.Title, got, want[it.Title])
		}
	}
}
