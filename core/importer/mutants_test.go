package importer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Tests where only the check under test can catch the input: every other part of the input is valid, so that
// removing or weakening the check makes the input pass (mutation testing, docs/engineering.md).

// writeOnceFailing fails the second write only.
type writeOnceFailing struct{ n int }

func (w *writeOnceFailing) Write(p []byte) (int, error) {
	w.n++
	if w.n == 2 {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func TestStreamGuards(t *testing.T) {
	// a write error is kept even if later writes would succeed
	wantErr(t, WriteStream(&writeOnceFailing{}, "x", sampleResult(t), nil), io.ErrClosedPipe)

	iso := record{K: recIsolation, Code: "x"}
	plain, _ := cbor.Marshal(&items.Plain{Type: items.TypeNote, Title: "n"})
	item := record{K: recItem, Plain: plain}
	att := func(sizes ...uint64) record {
		r := record{K: recItem, Plain: plain}
		for _, s := range sizes {
			r.Atts = append(r.Atts, attMeta{Name: "a", Type: "x/y", Size: s})
		}
		return r
	}
	data := func(b ...byte) record { return record{K: recData, Data: b} }
	end := func(n uint64) record { return record{K: recEnd, N: n} }
	l := DefaultStreamLimits
	bad := map[string]struct {
		b []byte
		l StreamLimits
	}{
		"end instead of isolation": {frames(end(0), end(0)), l},
		"end count too high":       {frames(iso, item, end(2)), l},
		"item over the limit":      {frames(iso, item, item, end(1)), StreamLimits{Total: 1 << 20, Items: 1, Attachment: 10, AttachmentTotal: 10}},
		"hint over the limit":      {frames(iso, record{K: recHint}, record{K: recHint}, end(0)), StreamLimits{Total: 1 << 20, Items: 1, Attachment: 10, AttachmentTotal: 10}},
		"attachment over limit":    {frames(iso, att(2), data(1, 2), end(1)), StreamLimits{Total: 1 << 20, Items: 10, Attachment: 1, AttachmentTotal: 10}},
		"attachments over total":   {frames(iso, att(2), data(1, 2), att(2), data(3, 4), end(2)), StreamLimits{Total: 1 << 20, Items: 10, Attachment: 10, AttachmentTotal: 3}},
		"data of another kind":     {frames(iso, att(2), record{K: recHint, Data: []byte{1, 2}}, end(1)), l},
		"item instead of data":     {frames(iso, att(2), item, end(1)), l},
		"data overflow":            {frames(iso, att(1), data(1, 2), end(1)), l},
		"too many attachments":     {frames(iso, att(make([]uint64, items.MaxAttachments+1)...), end(1)), l},
		"extra key": {append(frames(iso), frameOf(t, struct {
			K string `cbor:"k"`
			N uint64 `cbor:"n"`
			X uint64 `cbor:"x"`
		}{recEnd, 0, 1})...), l},
	}
	for name, c := range bad {
		if _, err := ReadStream(bytes.NewReader(c.b), c.l); !errors.Is(err, ErrStream) {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := map[string]struct {
		b []byte
		l StreamLimits
	}{
		"exactly the attachments":   {frames(iso, att(make([]uint64, items.MaxAttachments)...), end(1)), l},
		"exactly the item limit":    {frames(iso, item, end(1)), StreamLimits{Total: 1 << 20, Items: 1, Attachment: 10, AttachmentTotal: 10}},
		"exactly the attachment":    {frames(iso, att(1), data(1), end(1)), StreamLimits{Total: 1 << 20, Items: 10, Attachment: 1, AttachmentTotal: 1}},
		"attachment of a long name": {frames(iso, record{K: recItem, Plain: plain, Atts: []attMeta{{Name: strings.Repeat("n", items.MaxName), Type: "x"}}}, end(1)), l},
	}
	for name, c := range good {
		got, err := ReadStream(bytes.NewReader(c.b), c.l)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got.Result.Items) != 1 {
			t.Fatalf("%s: %d items, skips %+v", name, len(got.Result.Items), got.Result.Skips)
		}
	}
	if nameOK("a ") || !nameOK(strings.Repeat("n", items.MaxName)) || nameOK(strings.Repeat("n", items.MaxName+1)) {
		t.Fatal("nameOK")
	}
	// a frame of exactly MaxFrame bytes is read
	big := maxFrameData(t)
	b := frames(iso, att(uint64(len(big))), data(big...), end(1))
	if _, err := ReadStream(bytes.NewReader(b), DefaultStreamLimits); err != nil {
		t.Fatal("max frame", err)
	}
	// an oversized frame header allocates nothing large
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := ReadStream(bytes.NewReader(append(frames(iso), 0xff, 0xff, 0xff, 0xff)), DefaultStreamLimits)
	runtime.ReadMemStats(&after)
	wantErr(t, err, ErrStream)
	if after.TotalAlloc-before.TotalAlloc > 64<<20 {
		t.Fatalf("an oversized frame allocated %d bytes", after.TotalAlloc-before.TotalAlloc)
	}
}

// maxFrameData returns data whose data record encodes to exactly MaxFrame bytes.
func maxFrameData(t *testing.T) []byte {
	for n := MaxFrame - 64; n < MaxFrame; n++ {
		b, _ := cbor.Marshal(record{K: recData, Data: make([]byte, n)})
		if len(b) == MaxFrame {
			return make([]byte, n)
		}
	}
	t.Fatal("no size")
	return nil
}

func frameOf(t *testing.T, v any) []byte {
	b, err := cbor.Marshal(v)
	noErr(t, err)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

// edited returns a spec writer hook that edits one stage.
func edited(stage string, f func([]byte) []byte) func(string, []byte) []byte {
	return func(st string, b []byte) []byte {
		if st == stage {
			return f(b)
		}
		return b
	}
}

func TestKDBXGuards(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "Original"}}}}})
	cases := []struct {
		name string
		edit func(s *kdbxSpec)
		want error // nil: must parse
	}{
		{"negative custom data size", func(s *kdbxSpec) {
			s.edit = edited("header", func(b []byte) []byte { return append(b, kdbxCustom, 0, 0, 0, 0x80) })
		}, ErrFormat},
		{"kdbx 3.2", func(s *kdbxSpec) {
			s.major, s.cipher, s.rounds = 3, crypto.KDBXCipherAES256, 1
			s.edit = edited("file", func(b []byte) []byte { b[8] = 2; return b })
		}, nil},
		{"custom data of the header limit", func(s *kdbxSpec) {
			s.edit = edited("header", func(b []byte) []byte { return append(b, field4(kdbxCustom, make([]byte, MaxKDBXHeader))...) })
		}, nil},
		{"custom data above the header limit", func(s *kdbxSpec) {
			s.edit = edited("header", func(b []byte) []byte { return append(b, field4(kdbxCustom, make([]byte, MaxKDBXHeader+1))...) })
		}, ErrTooLarge},
		{"cipher of 17 bytes", func(s *kdbxSpec) {
			s.edit = edited("header", func(b []byte) []byte { return setField(b, 4, kdbxCipher, append(s.cipher[:], 0)) })
		}, ErrFormat},
		{"compression of 5 bytes", func(s *kdbxSpec) {
			s.edit = edited("header", func(b []byte) []byte { return setField(b, 4, kdbxCompression, []byte{1, 0, 0, 0, 0}) })
		}, ErrFormat},
		{"seed of 31 bytes", func(s *kdbxSpec) {
			s.edit = edited("header", func(b []byte) []byte { return setField(b, 4, kdbxMasterSeed, make([]byte, 31)) })
		}, ErrFormat},
		{"no header MAC", func(s *kdbxSpec) {
			s.edit = edited("file", func(b []byte) []byte { return b[:bytes.Index(b, []byte("\r\n\r\n"))+4+32+10] })
		}, ErrFormat},
		{"forged block", func(s *kdbxSpec) {
			// ChaCha20 is a stream cipher: flipping a ciphertext bit flips the same plaintext bit, here in the title,
			// which only the block MAC detects
			s.compress = false
			at := -1
			s.edit = func(st string, b []byte) []byte {
				switch st {
				case "plain":
					at = bytes.Index(b, []byte("Original"))
				case "file":
					head := bytes.Index(b, []byte("\r\n\r\n")) + 4 + 64
					i := head + at/s.blockSize*(36+s.blockSize) + 36 + at%s.blockSize
					b[i] ^= 1
				}
				return b
			}
		}, ErrFormat},
		{"uuid of 17 bytes", func(s *kdbxSpec) {
			s.edit = edited("vdict", func(b []byte) []byte {
				return bytes.Replace(b, append([]byte("\x05\x00\x00\x00$UUID\x10\x00\x00\x00"), kdbxArgon2id[:]...),
					append(append([]byte("\x05\x00\x00\x00$UUID\x11\x00\x00\x00"), kdbxArgon2id[:]...), 0), 1)
			})
		}, ErrFormat},
		{"vdict version 0", func(s *kdbxSpec) {
			s.edit = edited("vdict", func(b []byte) []byte { b[1] = 0; return b })
		}, ErrUnsupported},
		{"memory as bytes", func(s *kdbxSpec) {
			s.edit = edited("vdict", func(b []byte) []byte {
				return bytes.Replace(b, []byte("\x05\x01\x00\x00\x00M"), []byte("\x42\x01\x00\x00\x00M"), 1)
			})
		}, ErrFormat},
		{"lanes of 3 bytes", func(s *kdbxSpec) {
			s.edit = edited("vdict", func(b []byte) []byte {
				return bytes.Replace(b, []byte("\x01\x00\x00\x00P\x04\x00\x00\x00\x01\x00\x00\x00"), []byte("\x01\x00\x00\x00P\x03\x00\x00\x00\x01\x00\x00"), 1)
			})
		}, ErrFormat},
		{"salt twice", func(s *kdbxSpec) {
			s.edit = edited("vdict", func(b []byte) []byte {
				return append(b[:len(b)-1], vdictBytes(vdEntry{vdBytes, "S", bytes.Repeat([]byte{9}, 32)})[2:]...)
			})
		}, ErrFormat},
		{"empty attachment", func(s *kdbxSpec) { s.binaries = [][]byte{{}} }, nil},
	}
	for _, c := range cases {
		s := defaultSpec()
		s.xml = doc
		c.edit(s)
		r, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		if c.want == nil {
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if byTitle(t, r, "Original") == nil {
				t.Fatal(c.name)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestKDBXKDFBoundaries(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg=="})
	s := defaultSpec()
	s.xml, s.kdf, s.rounds = doc, kdbxAESKDF, 10
	f := s.write(t)
	o := opts("pw")
	o.KDF.AESRounds = 10
	if _, err := Parse(FormatKDBX, f, o); err != nil {
		t.Fatal("rounds at the limit", err)
	}
	s.rounds = crypto.MaxAESKDFRounds
	s.edit = edited("vdict", func(b []byte) []byte { return b })
	o.KDF.AESRounds = crypto.MaxAESKDFRounds - 1
	var need *NeedKDF
	if _, err := Parse(FormatKDBX, writeNoKDF(t, s), o); !errors.As(err, &need) {
		t.Fatal("hard limit itself is allowed", err)
	}
}

// writeNoKDF writes a file whose KDF is not run by the writer (the reader must stop before it).
func writeNoKDF(t *testing.T, s *kdbxSpec) []byte {
	rounds := s.rounds
	s.rounds = 1
	s.edit = edited("vdict", func(b []byte) []byte {
		return bytes.Replace(b, u64le(1), u64le(rounds), 1)
	})
	return s.write(t)
}

func TestKDBX3Guards(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "Original"}}}}})
	v3 := func(edit func(string, []byte) []byte) *kdbxSpec {
		s := defaultSpec()
		s.major, s.cipher, s.rounds, s.xml, s.edit, s.compress, s.blockSize = 3, crypto.KDBXCipherAES256, 2, doc, edit, false, 64
		return s
	}
	cases := []struct {
		name string
		edit func(string, []byte) []byte
		want error
	}{
		{"rounds of 9 bytes", edited("header", func(b []byte) []byte { return setField(b, 3, kdbxRounds3, append(u64le(2), 0)) }), ErrFormat},
		{"start bytes of 33", edited("header", func(b []byte) []byte {
			return setField(b, 3, kdbxStartBytes3, append(bytes.Repeat([]byte{0x55}, 32), 0))
		}), ErrFormat},
		{"stream id of 5 bytes", edited("header", func(b []byte) []byte { return setField(b, 3, kdbxStreamID3, []byte{3, 0, 0, 0, 0}) }), ErrFormat},
		{"only start bytes", edited("plain", func(b []byte) []byte { return b[:32] }), ErrFormat},
		{"second block labelled 0", edited("plain", func(b []byte) []byte {
			i := 32 + 40 + 64
			b[i] = 0
			return b
		}), ErrFormat},
	}
	for _, c := range cases {
		_, err := Parse(FormatKDBX, v3(c.edit).write(t), opts("pw"))
		if !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func TestKDBXDecompressionLimit(t *testing.T) {
	bomb := gz(t, make([]byte, MaxKDBXXML+1))
	for _, major := range []int{3, 4} {
		s := defaultSpec()
		s.major, s.cipher, s.rounds, s.compress = major, crypto.KDBXCipherAES256, 1, false
		s.xml = ""
		s.edit = edited("plain", func(b []byte) []byte {
			if major == 3 {
				return append(b[:32], hashedOne(bomb)...)
			}
			return bomb
		})
		s.edit2 = edited("header", func(b []byte) []byte {
			return setField(b, major, kdbxCompression, u32le(1))
		})
		_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
		wantErr(t, err, ErrTooLarge)
	}
}

// hashedOne is a KDBX 3.1 hashed block stream with one block.
func hashedOne(b []byte) []byte {
	h := crypto.Hash(b)
	out := binary.LittleEndian.AppendUint32(nil, 0)
	out = append(out, h[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(b)))
	out = append(out, b...)
	out = binary.LittleEndian.AppendUint32(out, 1)
	out = append(out, make([]byte, 32)...)
	return binary.LittleEndian.AppendUint32(out, 0)
}
