package logs_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
)

// bound has the field as the bodies carry it.
type bound struct {
	Head logs.HeadBinding `cbor:"head,omitzero"`
	Z    uint64           `cbor:"z"`
}

const hash32 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// TestHeadBinding (03 §5.1): the three states survive a round trip with fixed bytes and stay distinct.
func TestHeadBinding(t *testing.T) {
	var h logs.Hash
	if _, err := hex.Decode(h[:], []byte(hash32)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		head  logs.HeadBinding
		enc   string // of bound with z = 1
		named bool
	}{
		{"absent", logs.HeadBinding{}, "a1617a01", false},
		{"empty chain", logs.NoHead(), "a2617a01" + "6468656164f6", false},
		{"head 0", logs.BindHead(logs.HeadRef{Hash: h}), "a2617a01" + "6468656164a2" + "6373657100" + "64686173685820" + hash32, true},
		{"head 2^64-1", logs.BindHead(logs.HeadRef{Seq: 1<<64 - 1, Hash: h}),
			"a2617a01" + "6468656164a2" + "637365711bffffffffffffffff" + "64686173685820" + hash32, true},
	} {
		b, err := cbor.Marshal(bound{Head: tc.head, Z: 1})
		if err != nil || hex.EncodeToString(b) != tc.enc {
			t.Fatalf("%s: %v, %x, want %s", tc.name, err, b, tc.enc)
		}
		got := bound{Head: logs.BindHead(logs.HeadRef{Seq: 9})}
		if tc.name == "absent" {
			got = bound{}
		}
		if err := cbor.Unmarshal(b, &got); err != nil || got.Head != tc.head {
			t.Fatalf("%s: %v, read %+v", tc.name, err, got.Head)
		}
		r, named := got.Head.Head()
		if named != tc.named || got.Head.IsZero() != (tc.name == "absent") || (r.Hash == h) != named {
			t.Fatalf("%s: head %+v %v, zero %v", tc.name, r, named, got.Head.IsZero())
		}
	}
	// Without omitzero an absent field must not read as the empty chain.
	if _, err := cbor.Marshal(struct {
		Head logs.HeadBinding `cbor:"head"`
	}{}); !errors.Is(err, logs.ErrMalformed) {
		t.Fatalf("absent field encoded: %v", err)
	}
}

// TestHeadBindingStrict: everything but null and a complete canonical HeadRef is refused.
func TestHeadBindingStrict(t *testing.T) {
	seq, hash := "6373657101", "64686173685820"+hash32
	for name, head := range map[string]string{
		"empty map":        "a0",
		"no hash":          "a1" + seq,
		"no seq":           "a1" + hash,
		"other order":      "a2" + hash + seq,
		"foreign key":      "a3" + "616101" + seq + hash,
		"twice seq":        "a3" + seq + seq + hash,
		"long number":      "a2" + "637365711801" + hash,
		"negative number":  "a2" + "6373657120" + hash,
		"null seq":         "a2" + "63736571f6" + hash,
		"null hash":        "a2" + seq + "6468617368f6",
		"short hash":       "a2" + seq + "6468617368" + "581f" + hash32[2:],
		"long hash":        "a2" + seq + "6468617368" + "5821" + hash32 + "00",
		"text hash":        "a2" + seq + "6468617368" + "7820" + strings.Repeat("61", 32),
		"false":            "f4",
		"undefined":        "f7",
		"zero":             "00",
		"empty bytes":      "40",
		"empty list":       "80",
		"list of a head":   "81a2" + seq + hash,
		"indefinite map":   "bf" + seq + hash + "ff",
		"tagged null":      "c1f6",
		"null as two byte": "f816",
	} {
		b, err := hex.DecodeString("a2617a01" + "6468656164" + head)
		if err != nil {
			t.Fatal(name, err)
		}
		var got bound
		if err := cbor.Unmarshal(b, &got); err == nil {
			t.Errorf("%s: read as %+v", name, got.Head)
		}
		var h logs.HeadBinding
		if raw, _ := hex.DecodeString(head); h.UnmarshalCBOR(raw) == nil || !h.IsZero() {
			t.Errorf("%s: read alone as %+v", name, h)
		}
	}
}

// FuzzHeadBinding: what decodes is null or a head and encodes to the same bytes.
func FuzzHeadBinding(f *testing.F) {
	for _, b := range []logs.HeadBinding{logs.NoHead(), logs.BindHead(logs.HeadRef{Seq: 300})} {
		enc, err := cbor.Marshal(b)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(enc)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var h logs.HeadBinding
		if h.UnmarshalCBOR(b) != nil {
			return
		}
		enc, err := h.MarshalCBOR()
		if err != nil || !bytes.Equal(enc, b) || h.IsZero() {
			t.Fatalf("%x read as %+v, encodes to %x, %v", b, h, enc, err)
		}
	})
}
