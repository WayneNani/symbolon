package importer

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Test fixtures are generated here: a small KDBX writer (3.1 and 4), password-protected Bitwarden files and 1pux
// archives. Nothing in this file is a real secret.

func wantErr(t testing.TB, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

func noErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// opts returns options with a password and the default KDF limits.
func opts(password string) *Options {
	return &Options{Password: []byte(password), UsePassword: password != "", KDF: DefaultKDFLimits}
}

func mustParse(t testing.TB, format string, data []byte, o *Options) *Result {
	t.Helper()
	r, err := Parse(format, data, o)
	if err != nil {
		t.Fatalf("parse %s: %v", format, err)
	}
	return r
}

// field returns the value of the first field of a kind (and label, if given).
func field(p *items.Plain, kind string, label ...string) string {
	for _, f := range p.Fields {
		if f.Kind != kind {
			continue
		}
		if len(label) > 0 {
			if f.Label != label[0] {
				continue
			}
		}
		return f.Value
	}
	return ""
}

// byTitle returns the imported item with a title.
func byTitle(t testing.TB, r *Result, title string) *Item {
	t.Helper()
	for i := range r.Items {
		if r.Items[i].Plain.Title == title {
			return &r.Items[i]
		}
	}
	t.Fatalf("no item %q in %d items", title, len(r.Items))
	return nil
}

// hasNote reports whether a note with title and code exists.
func hasNote(list []Note, title, code string) bool {
	for _, n := range list {
		if n.Title == title {
			if n.Code == code {
				return true
			}
		}
	}
	return false
}

// KeePass test writer.

type kentry struct {
	strs    [][3]string // key, value, "p" if protected
	tags    string
	bins    [][2]string // name, ref
	history []kentry
}

type kgroup struct {
	name, uuid string
	entries    []kentry
	groups     []kgroup
}

func (e kentry) xml() string {
	var b strings.Builder
	b.WriteString("<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>")
	if e.tags != "" {
		b.WriteString("<Tags>" + e.tags + "</Tags>")
	}
	for _, s := range e.strs {
		if s[2] == "p" {
			fmt.Fprintf(&b, `<String><Key>%s</Key><Value Protected="True">§%s§</Value></String>`, esc(s[0]), s[1])
			continue
		}
		fmt.Fprintf(&b, "<String><Key>%s</Key><Value>%s</Value></String>", esc(s[0]), esc(s[1]))
	}
	for _, x := range e.bins {
		fmt.Fprintf(&b, `<Binary><Key>%s</Key><Value Ref="%s"/></Binary>`, x[0], x[1])
	}
	if len(e.history) > 0 {
		b.WriteString("<History>")
		for _, h := range e.history {
			b.WriteString(h.xml())
		}
		b.WriteString("</History>")
	}
	b.WriteString("</Entry>")
	return b.String()
}

// esc escapes XML text.
func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (g kgroup) xml() string {
	var b strings.Builder
	fmt.Fprintf(&b, "<Group><UUID>%s</UUID><Name>%s</Name>", g.uuid, g.name)
	for _, e := range g.entries {
		b.WriteString(e.xml())
	}
	for _, s := range g.groups {
		b.WriteString(s.xml())
	}
	b.WriteString("</Group>")
	return b.String()
}

// kdbxXML is a KeePass document; meta is inserted into Meta.
func kdbxXML(meta string, root kgroup) string {
	return `<?xml version="1.0" encoding="utf-8" standalone="yes"?>` + "\n<KeePassFile><Meta>" + meta +
		"</Meta><Root>" + root.xml() + "<DeletedObjects/></Root></KeePassFile>"
}

type kdbxSpec struct {
	major       int
	cipher      [16]byte
	kdf         [16]byte
	rounds      uint64
	argonM      uint64 // bytes
	argonI      uint64
	argonP      uint32
	argonV      uint32
	compress    bool
	stream      uint32
	password    string
	usePassword bool
	keyFile     []byte
	xml         string
	binaries    [][]byte // KDBX 4 inner header
	blockSize   int
	// edit changes a stage of the file: "header" (outer header fields before the end field), "vdict", "inner",
	// "plain" (decrypted payload), "file"
	edit func(stage string, b []byte) []byte
	// edit2 is a second hook, applied after edit
	edit2 func(stage string, b []byte) []byte
}

func defaultSpec() *kdbxSpec {
	return &kdbxSpec{major: 4, cipher: crypto.KDBXCipherChaCha20, kdf: kdbxArgon2id, argonM: 64 << 10, argonI: 1,
		argonP: 1, argonV: 0x13, compress: true, stream: crypto.KDBXStreamChaCha20, password: "pw", usePassword: true,
		blockSize: 64}
}

func (s *kdbxSpec) apply(stage string, b []byte) []byte {
	if s.edit != nil {
		b = s.edit(stage, b)
	}
	if s.edit2 != nil {
		b = s.edit2(stage, b)
	}
	return b
}

var protectedRE = regexp.MustCompile(`§([^§]*)§`)

// protect replaces §value§ markers by the protected encoding in document order.
func protect(t testing.TB, doc string, id uint32, key []byte) string {
	st, err := crypto.NewKDBXInnerStream(id, key)
	if err != nil {
		return doc // an unsupported stream on purpose: the document has no protected values
	}
	return protectedRE.ReplaceAllStringFunc(doc, func(m string) string {
		v := strings.Trim(m, "§")
		return base64.StdEncoding.EncodeToString(st.XOR([]byte(v)))
	})
}

func field4(id byte, v []byte) []byte {
	b := []byte{id}
	b = binary.LittleEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

func field3(id byte, v []byte) []byte {
	b := []byte{id}
	b = binary.LittleEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

func u32le(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
func u64le(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

// vdictBytes encodes a variant dictionary.
func vdictBytes(entries ...vdEntry) []byte {
	b := []byte{0x00, 0x01}
	for _, e := range entries {
		b = append(b, e.t)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(e.name)))
		b = append(b, e.name...)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(e.v)))
		b = append(b, e.v...)
	}
	return append(b, 0)
}

type vdEntry struct {
	t    byte
	name string
	v    []byte
}

func gz(t testing.TB, b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(b)
	noErr(t, err)
	noErr(t, w.Close())
	return buf.Bytes()
}

// composite computes the composite key independently of the code under test (KeePass's definition).
func (s *kdbxSpec) composite(t testing.TB) crypto.Secret {
	h := sha256.New()
	if s.usePassword {
		pw := sha256.Sum256([]byte(s.password))
		h.Write(pw[:])
	}
	if s.keyFile != nil {
		h.Write(testKeyFileKey(s.keyFile))
	}
	return crypto.Secret(h.Sum(nil))
}

var keyDataRE = regexp.MustCompile(`(?s)<Data[^>]*>(.*?)</Data>`)

// testKeyFileKey is KeePass's key-file rule, written independently: XML key files (1.0 base64, 2.0 hex), 32 raw
// bytes, 64 hex digits, else SHA-256 of the file. A broken XML key file is hashed like any file.
func testKeyFileKey(kf []byte) []byte {
	if m := keyDataRE.FindSubmatch(kf); m != nil {
		if bytes.Contains(kf, []byte("<KeyFile>")) {
			data := strings.Join(strings.Fields(string(m[1])), "")
			if bytes.Contains(kf, []byte("<Version>2")) {
				k, err := hex.DecodeString(data)
				if err == nil {
					return k
				}
			}
			if k, err := base64.StdEncoding.DecodeString(data); err == nil {
				if len(k) == 32 {
					return k
				}
			}
		}
	}
	if len(kf) == 32 {
		return kf
	}
	if len(kf) == 64 {
		if k, err := hex.DecodeString(string(kf)); err == nil {
			return k
		}
	}
	sum := sha256.Sum256(kf)
	return sum[:]
}

// write builds the file.
func (s *kdbxSpec) write(t testing.TB) []byte {
	t.Helper()
	if s.major == 3 {
		return s.write3(t)
	}
	seed := bytes.Repeat([]byte{0x11}, 32)
	iv := bytes.Repeat([]byte{0x22}, 12)
	if s.cipher == crypto.KDBXCipherAES256 {
		iv = bytes.Repeat([]byte{0x22}, 16)
	}
	salt := bytes.Repeat([]byte{0x33}, 32)
	var vd []byte
	var transformed crypto.Secret
	var err error
	if s.kdf == kdbxAESKDF {
		vd = vdictBytes(vdEntry{vdBytes, "$UUID", s.kdf[:]}, vdEntry{vdUInt64, "R", u64le(s.rounds)},
			vdEntry{vdBytes, "S", salt})
		transformed, err = crypto.KDBXAESKDF(s.composite(t), salt, s.rounds)
	} else {
		vd = vdictBytes(vdEntry{vdBytes, "$UUID", s.kdf[:]}, vdEntry{vdBytes, "S", salt},
			vdEntry{vdUInt32, "P", u32le(s.argonP)}, vdEntry{vdUInt64, "M", u64le(s.argonM)},
			vdEntry{vdUInt64, "I", u64le(s.argonI)}, vdEntry{vdUInt32, "V", u32le(s.argonV)})
		v := crypto.Argon2d
		if s.kdf == kdbxArgon2id {
			v = crypto.Argon2id
		}
		p := crypto.Argon2Params{Variant: v, Memory: uint32(s.argonM / 1024), Iterations: uint32(s.argonI),
			Parallelism: s.argonP, Salt: salt}
		transformed, err = crypto.Argon2(p, s.composite(t), 32)
	}
	if err != nil {
		transformed = make(crypto.Secret, 32) // invalid parameters on purpose: the reader must refuse them
	}
	vd = s.apply("vdict", vd)
	comp := uint32(0)
	if s.compress {
		comp = 1
	}
	fields := append(field4(kdbxCipher, s.cipher[:]), field4(kdbxCompression, u32le(comp))...)
	fields = append(fields, field4(kdbxMasterSeed, seed)...)
	fields = append(fields, field4(kdbxIV, iv)...)
	fields = append(fields, field4(kdbxKDF, vd)...)
	fields = s.apply("header", fields)
	raw := append(append(append([]byte{}, kdbxSignature...), 0x01, 0x00, 0x04, 0x00), fields...)
	raw = append(raw, field4(kdbxEnd, []byte("\r\n\r\n"))...)
	sum := crypto.Hash(raw)
	ck, base, _ := crypto.KDBXKeys(seed, transformed)
	streamKey := bytes.Repeat([]byte{0x44}, 64)
	inner := field4(innerStreamID, u32le(s.stream))
	inner = append(inner, field4(innerStreamKey, streamKey)...)
	for _, b := range s.binaries {
		inner = append(inner, field4(innerBinary, append([]byte{1}, b...))...)
	}
	inner = append(inner, field4(kdbxEnd, nil)...)
	inner = s.apply("inner", inner)
	pt := append(inner, protect(t, s.xml, s.stream, streamKey)...)
	if s.compress {
		pt = gz(t, pt)
	}
	pt = s.apply("plain", pt)
	ct, err := crypto.KDBXEncrypt(s.cipher, ck, iv, pt)
	noErr(t, err)
	out := append(append(raw, sum[:]...), crypto.KDBXHeaderMAC(base, raw)...)
	index := uint64(0)
	for len(ct) > 0 {
		n := min(len(ct), s.blockSize)
		out = append(out, crypto.KDBXBlockMAC(base, index, ct[:n])...)
		out = binary.LittleEndian.AppendUint32(out, uint32(n))
		out = append(out, ct[:n]...)
		ct = ct[n:]
		index++
	}
	out = append(out, crypto.KDBXBlockMAC(base, index, nil)...)
	out = binary.LittleEndian.AppendUint32(out, 0)
	return s.apply("file", out)
}

func (s *kdbxSpec) write3(t testing.TB) []byte {
	t.Helper()
	seed := bytes.Repeat([]byte{0x11}, 32)
	iv := bytes.Repeat([]byte{0x22}, 16)
	tseed := bytes.Repeat([]byte{0x33}, 32)
	streamKey := bytes.Repeat([]byte{0x44}, 32)
	start := bytes.Repeat([]byte{0x55}, 32)
	comp := uint32(0)
	if s.compress {
		comp = 1
	}
	fields := append(field3(kdbxCipher, s.cipher[:]), field3(kdbxCompression, u32le(comp))...)
	fields = append(fields, field3(kdbxComment3, []byte("comment"))...)
	fields = append(fields, field3(kdbxMasterSeed, seed)...)
	fields = append(fields, field3(kdbxSeed3, tseed)...)
	fields = append(fields, field3(kdbxRounds3, u64le(s.rounds))...)
	fields = append(fields, field3(kdbxIV, iv)...)
	fields = append(fields, field3(kdbxStreamKey3, streamKey)...)
	fields = append(fields, field3(kdbxStartBytes3, start)...)
	fields = append(fields, field3(kdbxStreamID3, u32le(s.stream))...)
	fields = s.apply("header", fields)
	raw := append(append(append([]byte{}, kdbxSignature...), 0x01, 0x00, 0x03, 0x00), fields...)
	raw = append(raw, field3(kdbxEnd, []byte("\r\n\r\n"))...)
	hh := crypto.Hash(raw)
	doc := strings.ReplaceAll(s.xml, "{{HEADERHASH}}", base64.StdEncoding.EncodeToString(hh[:]))
	body := []byte(protect(t, doc, s.stream, streamKey))
	if s.compress {
		body = gz(t, body)
	}
	var blocks []byte
	index := uint32(0)
	for len(body) > 0 {
		n := min(len(body), s.blockSize)
		h := crypto.Hash(body[:n])
		blocks = binary.LittleEndian.AppendUint32(blocks, index)
		blocks = append(blocks, h[:]...)
		blocks = binary.LittleEndian.AppendUint32(blocks, uint32(n))
		blocks = append(blocks, body[:n]...)
		body = body[n:]
		index++
	}
	blocks = binary.LittleEndian.AppendUint32(blocks, index)
	blocks = append(blocks, make([]byte, 32)...)
	blocks = binary.LittleEndian.AppendUint32(blocks, 0)
	tr, err := crypto.KDBXAESKDF(s.composite(t), tseed, s.rounds)
	noErr(t, err)
	ck, _, _ := crypto.KDBXKeys(seed, tr)
	pt := s.apply("plain", append(append([]byte{}, start...), blocks...))
	ct, err := crypto.KDBXEncrypt(s.cipher, ck, iv, pt)
	noErr(t, err)
	return s.apply("file", append(raw, ct...))
}

// Bitwarden test writer.

func bitwardenEncrypted(t testing.TB, password string, kdfType int, iterations, memory, parallelism uint64, inner []byte) []byte {
	t.Helper()
	salt := "c2FsdHNhbHQ="
	var key crypto.Secret
	var err error
	if kdfType == bwKDFPBKDF2 {
		key, err = crypto.PBKDF2SHA256([]byte(password), []byte(salt), int(iterations), 32)
	} else {
		h := crypto.Hash([]byte(salt))
		key, err = crypto.Argon2(crypto.Argon2Params{Variant: crypto.Argon2id, Memory: uint32(memory << 10),
			Iterations: uint32(iterations), Parallelism: uint32(parallelism), Salt: h[:]}, []byte(password), 32)
	}
	noErr(t, err)
	enc, _ := crypto.HKDFExpand(key, []byte("enc"), 32)
	mac, _ := crypto.HKDFExpand(key, []byte("mac"), 32)
	encString := func(pt []byte) string {
		iv := bytes.Repeat([]byte{7}, 16)
		ct, tag, err := crypto.EncThenMACSeal(enc, mac, iv, pt)
		noErr(t, err)
		return "2." + base64.StdEncoding.EncodeToString(iv) + "|" + base64.StdEncoding.EncodeToString(ct) + "|" +
			base64.StdEncoding.EncodeToString(tag)
	}
	f := map[string]any{"encrypted": true, "passwordProtected": true, "salt": salt, "kdfType": kdfType,
		"kdfIterations": iterations, "kdfMemory": memory, "kdfParallelism": parallelism,
		"encKeyValidation_DO_NOT_EDIT": encString([]byte("validation")), "data": encString(inner)}
	b, err := json.Marshal(f)
	noErr(t, err)
	return b
}

// 1pux test writer.

type zfile struct {
	name string
	data []byte
	// method overrides the compression method (default deflate)
	method uint16
}

func zipOf(t testing.TB, files ...zfile) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range files {
		m := f.method
		if m == 0 {
			m = zip.Deflate
		}
		fw, err := w.CreateHeader(&zip.FileHeader{Name: f.name, Method: m})
		noErr(t, err)
		_, err = fw.Write(f.data)
		noErr(t, err)
	}
	noErr(t, w.Close())
	return buf.Bytes()
}
