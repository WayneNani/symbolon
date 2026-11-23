package importer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

func TestSmallHelpers(t *testing.T) {
	if decodeUUID(strings.Repeat("ab", 15)) != nil || decodeUUID(strings.Repeat("ab", 17)) != nil {
		t.Fatal("uuid length")
	}
	for _, in := range []string{"001/2030", "01/20301", "0x/2030"} {
		if yearMonth([]items.Field{{Kind: items.KindCardExpiry, Value: in}}, []bool{false}) != "" {
			t.Fatal(in)
		}
	}
	if orNil([]byte{1}, errors.New("x")) != nil || orNil([]byte{1}, nil) == nil {
		t.Fatal("orNil")
	}
	m := map[string]json.RawMessage{}
	var want []string
	for i := range 20 {
		k := string(rune('a' + i))
		m[k] = nil
		want = append(want, k)
	}
	if !slices.Equal(sortedKeys(m), want) {
		t.Fatal("sorted")
	}
	for _, n := range []int{63, 65} {
		f := []byte(strings.Repeat("a", n))
		sum := sha256.Sum256(f)
		if k, _ := keyFileKey(f); !bytes.Equal(k, sum[:]) {
			t.Fatalf("%d hex digits", n)
		}
	}
	if !zipNameOK("a/./b") || !zipNameOK("a/.../b") {
		t.Fatal("dots")
	}
	// a second invalid TOTP value is kept once
	r := &Result{}
	b := newBuilder(items.TypeLogin)
	b.p.TOTP = &items.TOTP{Secret: []byte{1}}
	b.otp(r, "x", "invalid!")
	if len(b.p.Fields) != 1 {
		t.Fatalf("%d fields", len(b.p.Fields))
	}
}

func TestPasskeyReasons(t *testing.T) {
	key := passkeyFixture(t)
	full := func() *items.Passkey {
		return &items.Passkey{PrivateKey: key, CredentialID: []byte{1}, UserHandle: []byte{1}, RPID: "x"}
	}
	cases := []func(k *items.Passkey, b *builder){
		func(k *items.Passkey, _ *builder) { k.CredentialID = nil },
		func(k *items.Passkey, _ *builder) { k.UserHandle = nil },
		func(k *items.Passkey, _ *builder) { k.RPID = "" },
		func(_ *items.Passkey, b *builder) { b.p.Passkey = &items.Passkey{} },
		func(_ *items.Passkey, b *builder) { b.p.Type = items.TypeNote },
	}
	for i, edit := range cases {
		r := &Result{}
		b := newBuilder(items.TypeLogin)
		k := full()
		edit(k, b)
		setPasskey(r, b, k)
		if b.p.Passkey == k {
			t.Fatalf("case %d: stored", i)
		}
		if !hasNote(r.Skips, "", SkipPasskey) {
			t.Fatalf("case %d: %+v", i, r.Skips)
		}
	}
	r := &Result{}
	b := newBuilder(items.TypeLogin)
	k := full()
	setPasskey(r, b, k)
	if b.p.Passkey != k {
		t.Fatal("valid passkey")
	}
}

func TestKDBXKeyFileGuards(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg=="})
	big := make([]byte, MaxKeyFile)
	s := defaultSpec()
	s.xml, s.keyFile = doc, big
	o := opts("pw")
	o.KeyFile = big
	if _, err := Parse(FormatKDBX, s.write(t), o); err != nil {
		t.Fatal("key file at the limit", err)
	}
	s.keyFile = nil
	o.KeyFile = []byte(`<KeyFile><Meta><Version>3.0</Version></Meta></KeyFile>`)
	_, err := Parse(FormatKDBX, s.write(t), o)
	wantErr(t, err, ErrUnsupported)
	// xml key files
	data := bytes.Repeat([]byte{0x12}, 32)
	cases := map[string]error{
		`<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="00000000">` + hex.EncodeToString(data) + `</Data></Key></KeyFile>`: ErrFormat,
		`<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>` + base64.StdEncoding.EncodeToString(data) + `!</Data></Key></KeyFile>`: ErrFormat,
	}
	for in, want := range cases {
		if _, ok, err := xmlKeyFile([]byte(in)); !ok || !errors.Is(err, want) {
			t.Fatalf("%.60s: %v %v", in, ok, err)
		}
	}
	if _, ok, _ := xmlKeyFile([]byte(`<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data Protected="True">AAAA</Data></Key></KeyFile>`)); ok {
		t.Fatal("protected data in a key file")
	}
}

func TestKDBXPayloadGuards(t *testing.T) {
	doc := kdbxXML("", kgroup{name: "R", uuid: "cg==", entries: []kentry{{strs: [][3]string{{"Title", "x"}}}}})
	// a gzip stream whose data is complete but whose CRC is wrong
	s := defaultSpec()
	s.xml, s.cipher = doc, crypto.KDBXCipherAES256
	s.edit = edited("plain", func(b []byte) []byte { b[len(b)-5] ^= 1; return b })
	_, err := Parse(FormatKDBX, s.write(t), opts("pw"))
	wantErr(t, err, ErrFormat)
	// memory given as 9 bytes
	s = defaultSpec()
	s.xml = doc
	s.edit = edited("vdict", func(b []byte) []byte {
		return bytes.Replace(b, append([]byte("\x05\x01\x00\x00\x00M\x08\x00\x00\x00"), u64le(64<<10)...),
			append(append([]byte("\x05\x01\x00\x00\x00M\x09\x00\x00\x00"), u64le(64<<10)...), 0), 1)
	})
	_, err = Parse(FormatKDBX, s.write(t), opts("pw"))
	wantErr(t, err, ErrFormat)
	// a KDBX 3.1 payload that decrypts to nothing
	s = defaultSpec()
	s.major, s.cipher, s.rounds, s.xml = 3, crypto.KDBXCipherAES256, 1, doc
	s.edit = edited("plain", func(b []byte) []byte { return b[:0] })
	_, err = Parse(FormatKDBX, s.write(t), opts("pw"))
	wantErr(t, err, ErrPassword)
}

func TestStreamDropGuards(t *testing.T) {
	iso := record{K: recIsolation, Code: "x"}
	plain, _ := cbor.Marshal(&items.Plain{Type: items.TypeNote, Title: "n"})
	att := func(sizes ...uint64) record {
		r := record{K: recItem, Plain: plain}
		for _, s := range sizes {
			r.Atts = append(r.Atts, attMeta{Name: "a", Type: "x/y", Size: s})
		}
		return r
	}
	lim := StreamLimits{Total: 1 << 20, Items: 10, Attachment: 1, AttachmentTotal: 2}
	cases := map[string][]byte{
		"too many attachments, end 0": frames(iso, att(make([]uint64, items.MaxAttachments+1)...), record{K: recEnd}),
		"attachment size, end 0":      frames(iso, att(2), record{K: recEnd}),
		"attachment size, end 1":      frames(iso, att(2), record{K: recEnd, N: 1}),
		"attachment total, end 1":     frames(iso, att(1, 1, 1), record{K: recData, Data: []byte{1}}, record{K: recData, Data: []byte{2}}, record{K: recEnd, N: 1}),
	}
	for name, b := range cases {
		if _, err := ReadStream(bytes.NewReader(b), lim); !errors.Is(err, ErrStream) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
