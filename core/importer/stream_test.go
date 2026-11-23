package importer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

func sampleResult(t *testing.T) *Result {
	ssh, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	pk, _ := crypto.GenerateSSHKey(crypto.SSHKindECDSA)
	big := bytes.Repeat([]byte{'z'}, chunkSize+10)
	return &Result{
		Items: []Item{
			{Plain: &items.Plain{Type: items.TypeLogin, Title: "L", Fields: []items.Field{{Kind: items.KindPassword, Value: "p"}},
				Passkey: &items.Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, PrivateKey: pk.PKCS8()}},
				Attachments: []Attachment{{Name: "a.txt", MediaType: "text/plain", Data: big}, {Name: "b", MediaType: "x/y", Data: nil}}},
			{Plain: &items.Plain{Type: items.TypeFile, Title: "F", Notes: "n"}, Attachments: []Attachment{{Name: "f", MediaType: "x/y", Data: []byte("1")}}},
			{Plain: &items.Plain{Type: items.TypeSSHKey, Title: "K", Fields: []items.Field{{Kind: items.KindSSHPrivateKey, Value: ssh.MarshalOpenSSH("", nil)}}}},
		},
		Skips: []Note{{Title: "S", Code: SkipTrash}, {Title: "L", Code: SkipTOTP, Partial: true}},
		Hints: []Note{{Title: "K", Code: HintLoad}},
	}
}

func roundTrip(t *testing.T, r *Result, err error, l StreamLimits) (*StreamResult, error) {
	var buf bytes.Buffer
	noErr(t, WriteStream(&buf, "full", r, err))
	return ReadStream(&buf, l)
}

func TestStreamRoundTrip(t *testing.T) {
	r := sampleResult(t)
	got, err := roundTrip(t, r, nil, DefaultStreamLimits)
	noErr(t, err)
	if got.Isolation != "full" || got.Err != nil || len(got.Result.Items) != 3 {
		t.Fatalf("%+v", got)
	}
	l := got.Result.Items[0]
	if !bytes.Equal(l.Attachments[0].Data, r.Items[0].Attachments[0].Data) || len(l.Attachments[1].Data) != 0 {
		t.Fatal("attachment data")
	}
	if got.Result.Items[1].Plain.Type != items.TypeFile {
		t.Fatal("file item")
	}
	if len(got.Result.Skips) != 2 || !got.Result.Skips[1].Partial || got.Result.Hints[0].Code != HintLoad {
		t.Fatal("notes")
	}
	for _, e := range []error{ErrNeedPassword, ErrPassword, ErrFormat, ErrUnsupported, ErrTooLarge, ErrKDFLimit, ErrRestricted} {
		got, err := roundTrip(t, nil, e, DefaultStreamLimits)
		noErr(t, err)
		wantErr(t, got.Err, e)
	}
	got, err = roundTrip(t, nil, &NeedKDF{Cost: KDF{Kind: "argon2id", Memory: 1 << 20, Iterations: 3, Parallelism: 2}}, DefaultStreamLimits)
	noErr(t, err)
	var need *NeedKDF
	if !errors.As(got.Err, &need) || need.Cost.Memory != 1<<20 {
		t.Fatal(got.Err)
	}
	// an unknown parse error is reported as "internal", which the parent does not accept
	_, err = roundTrip(t, nil, errors.New("boom"), DefaultStreamLimits)
	wantErr(t, err, ErrStream)
}

type failWriter struct{ n int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.n == 0 {
		return 0, io.ErrClosedPipe
	}
	f.n--
	return len(p), nil
}

func TestWriteStreamErrors(t *testing.T) {
	wantErr(t, WriteStream(&failWriter{}, "x", &Result{}, nil), io.ErrClosedPipe)
	wantErr(t, WriteStream(&failWriter{n: 1}, "x", sampleResult(t), nil), io.ErrClosedPipe)
	bad := &Result{Items: []Item{{Plain: &items.Plain{Type: items.TypeFile, Fields: []items.Field{{Kind: "text", Value: "v"}}}}}}
	wantErr(t, WriteStream(io.Discard, "x", bad, nil), ErrFormat)
}

func frame(rec record) []byte {
	b, _ := cbor.Marshal(rec)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func frames(recs ...record) []byte {
	var out []byte
	for _, r := range recs {
		out = append(out, frame(r)...)
	}
	return out
}

func TestReadStreamViolations(t *testing.T) {
	iso := record{K: recIsolation, Code: "x"}
	end := record{K: recEnd}
	plain, _ := cbor.Marshal(&items.Plain{Type: items.TypeNote, Title: "n"})
	item := record{K: recItem, Plain: plain}
	att := func(size uint64) record {
		return record{K: recItem, Plain: plain, Atts: []attMeta{{Name: "a", Type: "x/y", Size: size}}}
	}
	cases := map[string][]byte{
		"empty":           nil,
		"not isolation":   frames(end),
		"unknown kind":    frames(iso, record{K: "mystery"}),
		"huge frame":      append(frames(iso), 0xff, 0xff, 0xff, 0xff),
		"truncated frame": append(frames(iso), 0, 0, 0, 9, 1),
		"bad cbor":        append(frames(iso), 0, 0, 0, 1, 0xff),
		"after end":       frames(iso, end, end),
		"count":           frames(iso, item, end),
		"no end":          frames(iso, item),
		"error code":      frames(iso, record{K: recError, Code: "nope"}),
		"data kind":       frames(iso, att(2), item),
		"data overflow":   frames(iso, att(1), record{K: recData, Data: []byte{1, 2}}),
		"attachment size": frames(iso, att(MaxAttachment+1)),
		"many atts":       frames(iso, record{K: recItem, Plain: plain, Atts: make([]attMeta, items.MaxAttachments+1)}),
	}
	for name, b := range cases {
		if _, err := ReadStream(bytes.NewReader(b), DefaultStreamLimits); !errors.Is(err, ErrStream) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	ok := frames(iso, item, record{K: recEnd, N: 1})
	if _, err := ReadStream(bytes.NewReader(ok), DefaultStreamLimits); err != nil {
		t.Fatal(err)
	}
	l := DefaultStreamLimits
	l.Total = int64(len(ok)) - 1
	_, err := ReadStream(bytes.NewReader(ok), l)
	wantErr(t, err, ErrStream)
	l.Total = int64(len(ok))
	if _, err := ReadStream(bytes.NewReader(ok), l); err != nil {
		t.Fatal("exact total", err)
	}
	l = DefaultStreamLimits
	l.Items = 1
	_, err = ReadStream(bytes.NewReader(frames(iso, item, item, record{K: recEnd, N: 2})), l)
	wantErr(t, err, ErrStream)
	_, err = ReadStream(bytes.NewReader(frames(iso, item, record{K: recSkip, Title: "s"}, record{K: recEnd, N: 1})), l)
	wantErr(t, err, ErrStream)
	l = DefaultStreamLimits
	l.AttachmentTotal = 3
	twoAtts := frames(iso, att(2), record{K: recData, Data: []byte{1, 2}}, att(2))
	_, err = ReadStream(bytes.NewReader(twoAtts), l)
	wantErr(t, err, ErrStream)
	l.AttachmentTotal = 4
	exact := frames(iso, att(2), record{K: recData, Data: []byte{1, 2}}, att(2), record{K: recData, Data: []byte{3, 4}}, record{K: recEnd, N: 2})
	if _, err := ReadStream(bytes.NewReader(exact), l); err != nil {
		t.Fatal("exact attachment total", err)
	}
	l.Attachment = 1
	_, err = ReadStream(bytes.NewReader(frames(iso, att(2))), l)
	wantErr(t, err, ErrStream)
	if _, err := ReadStream(bytes.NewReader(frames(iso, att(1), record{K: recData, Data: []byte{1}}, record{K: recEnd, N: 1})), l); err != nil {
		t.Fatal("exact attachment", err)
	}
	// the maximal frame is accepted
	big := make([]byte, MaxFrame)
	if _, err := ReadStream(bytes.NewReader(append(append(frames(iso), 0, 0x20, 0, 0), big...)), DefaultStreamLimits); !errors.Is(err, ErrStream) {
		t.Fatal(err) // zeros are no valid record, but the frame is read
	}
}

func TestValidate(t *testing.T) {
	enc := func(p *items.Plain) []byte { b, _ := cbor.Marshal(p); return b }
	ssh, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	note := &items.Plain{Type: items.TypeNote, Title: "N"}
	cases := []struct {
		name string
		p    []byte
		file bool
		atts []Attachment
		want string
	}{
		{"ok", enc(note), false, nil, ""},
		{"garbage", []byte{1}, false, nil, SkipInvalid},
		{"unknown type", enc(&items.Plain{Type: "future"}), false, nil, SkipInvalid},
		{"tombstone", enc(&items.Plain{Type: items.TypeTombstone}), false, nil, SkipInvalid},
		{"trashed", enc(&items.Plain{Type: items.TypeNote, Trashed: 5}), false, nil, SkipInvalid},
		{"pw changed", enc(&items.Plain{Type: items.TypeLogin, PwChanged: 5}), false, nil, SkipInvalid},
		{"refs", enc(&items.Plain{Type: items.TypeNote, Attachments: []items.AttachmentRef{{ID: items.ID{1}, Name: "a", MediaType: "b", Chunks: 1, Hashes: []items.Hash{{}}, Key: []byte{1}}}}), false, nil, SkipInvalid},
		{"att name", enc(note), false, []Attachment{{Name: "", MediaType: "x"}}, SkipAttachment},
		{"att type", enc(note), false, []Attachment{{Name: "a", MediaType: strings.Repeat("x", 256)}}, SkipAttachment},
		{"att nfc", enc(note), false, []Attachment{{Name: "á", MediaType: "x"}}, SkipAttachment},
		{"att on totp", enc(&items.Plain{Type: items.TypeTOTP, TOTP: &items.TOTP{Secret: []byte{1}}}), false, []Attachment{{Name: "a", MediaType: "x"}}, SkipAttachment},
		{"passkey", enc(&items.Plain{Type: items.TypeLogin, Passkey: &items.Passkey{CredentialID: []byte{1}, RPID: "x", UserHandle: []byte{1}, PrivateKey: []byte{1}}}), false, nil, SkipPasskey},
		{"ssh", enc(&items.Plain{Type: items.TypeSSHKey, Fields: []items.Field{{Kind: items.KindSSHPrivateKey, Value: "x"}}}), false, nil, SkipSSHKey},
		{"ssh ok", enc(&items.Plain{Type: items.TypeSSHKey, Fields: []items.Field{{Kind: items.KindSSHPrivateKey, Value: ssh.MarshalOpenSSH("", nil)}}}), false, nil, ""},
		{"file", enc(note), true, []Attachment{{Name: "a", MediaType: "x"}}, ""},
		{"file no att", enc(note), true, nil, SkipInvalid},
		{"file fields", enc(&items.Plain{Type: items.TypeNote, Fields: []items.Field{{Kind: "text", Value: "v"}}}), true, []Attachment{{Name: "a", MediaType: "x"}}, SkipInvalid},
		{"file login", enc(&items.Plain{Type: items.TypeLogin}), true, []Attachment{{Name: "a", MediaType: "x"}}, SkipInvalid},
	}
	for _, c := range cases {
		p, code := Validate(c.p, c.file, c.atts)
		if code != c.want {
			t.Fatalf("%s: %q", c.name, code)
		}
		if p == nil {
			t.Fatal("nil plain")
		}
	}
	if _, err := encodePending(&items.Plain{Type: items.TypeFile, Fields: []items.Field{{Kind: "text", Value: "v"}}}); err == nil {
		t.Fatal("file with fields")
	}
}

func TestStreamNeedWithoutCost(t *testing.T) {
	_, err := ReadStream(bytes.NewReader(frames(record{K: recIsolation}, record{K: recNeed})), DefaultStreamLimits)
	wantErr(t, err, ErrStream)
}
