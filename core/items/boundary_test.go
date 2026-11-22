package items

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
)

// TestExactLimits pins the exact schema limits: a value of exactly the maximum passes (mutation testing: `>` vs
// `>=`). Equivalent boundary mutants are listed in docs/mutation-equivalents.md.
func TestExactLimits(t *testing.T) {
	if !textOK("abc", 3) || textOK("abcd", 3) {
		t.Fatal("textOK")
	}
	if !bytesOK([]byte{1, 2, 3}, 3) || bytesOK(make([]byte, 4), 3) {
		t.Fatal("bytesOK")
	}
	if !textsOK([]string{"a", "b"}, 2, 1) || textsOK([]string{"a", "b", "c"}, 2, 1) {
		t.Fatal("textsOK")
	}
	fields := make([]Field, MaxFields)
	for i := range fields {
		fields[i] = Field{Kind: "text", Value: "v"}
	}
	if !fieldsOK(fields) || fieldsOK(append(fields, fields[0])) {
		t.Fatal("fieldsOK")
	}
	ref := func() AttachmentRef {
		return AttachmentRef{ID: randomID(), Name: "a", MediaType: "text/plain", Length: 1, Chunks: 1,
			Hashes: []Hash{{}}, Key: make([]byte, wrappedKeySize)}
	}
	refs := make([]AttachmentRef, 0, MaxAttachments+1)
	for range MaxAttachments {
		refs = append(refs, ref())
	}
	if !attachmentsOK(refs) || attachmentsOK(append(refs, ref())) {
		t.Fatal("attachmentsOK")
	}
	big := ref()
	big.Length, big.Chunks, big.Hashes = (MaxChunks-1)*ChunkSize, MaxChunks, make([]Hash, MaxChunks)
	if !big.ok() {
		t.Fatal("MaxChunks chunks")
	}
	big.Length, big.Chunks, big.Hashes = MaxChunks*ChunkSize, MaxChunks+1, make([]Hash, MaxChunks+1)
	if big.ok() {
		t.Fatal("more than MaxChunks chunks")
	}
	totp := &TOTP{Secret: []byte{1}, Period: MaxTOTPPeriod}
	if !totp.ok() {
		t.Fatal("MaxTOTPPeriod")
	}
	totp.Period++
	if totp.ok() {
		t.Fatal("period above MaxTOTPPeriod")
	}
	if itemClass(256) != 256 || itemClass(257) != 1024 || itemClass(1024) != 1024 {
		t.Fatal("itemClass")
	}
	// A plaintext of exactly MaxPlain bytes parses.
	p := &Plain{Type: TypeNote, Notes: strings.Repeat("a", 70000)}
	enc, err := cbor.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	p.Notes = strings.Repeat("a", MaxPlain-(len(enc)-70000))
	enc, err = cbor.Marshal(p)
	if err != nil || len(enc) != MaxPlain {
		t.Fatal("size", len(enc), err)
	}
	if _, err := ParsePlain(enc); err != nil {
		t.Fatal("plaintext of MaxPlain bytes", err)
	}
}
