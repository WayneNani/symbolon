package requestlink

// Guards whose input a later check would reject with the same error class: the tests use inputs that pass every
// other check (authentic ciphertexts of oversized plaintexts, states with a consistent wrap), check the step's
// cause in the error chain, or measure allocations for size limits (docs/engineering.md, testing standard 9).

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// wantCause checks that err is class e with a cause in its chain (not the bare sentinel).
func wantCause(t *testing.T, err error, e Error, c error) {
	t.Helper()
	if !errors.Is(err, e) || err == error(e) { //nolint:errorlint // the bare sentinel has no cause
		t.Fatalf("err = %v, want %v with a cause", err, e)
	}
	if c != nil && !errors.Is(err, c) {
		t.Fatalf("err = %v, want cause %v", err, c)
	}
}

func TestLimitsBeforeDecoding(t *testing.T) {
	terms, _ := cbor.Marshal(validTerms())
	over := make([]byte, MaxTerms+1)
	if n := testing.AllocsPerRun(10, func() { _, _ = ParseTerms(over) }); n != 0 {
		t.Fatalf("oversized terms allocated %v times", n)
	}
	exact := append(bytes.Clone(terms), make([]byte, MaxTerms-len(terms))...)
	if n := testing.AllocsPerRun(10, func() { _, _ = ParseTerms(exact) }); n == 0 {
		t.Fatal("terms of exactly the limit did not reach the decoder")
	}
	r := create(t, opts(""))
	// OpenState's arguments escape (two allocations on entry), so the state limit is measured relative to them.
	bigState := make([]byte, MaxState+1)
	overState := testing.AllocsPerRun(10, func() { _, _ = OpenState(bigState, r.Link.ID, testOwner.Account, akOf) })
	exactState := append(bytes.Clone(r.State), make([]byte, MaxState-len(r.State))...)
	at := testing.AllocsPerRun(10, func() { _, _ = OpenState(exactState, r.Link.ID, testOwner.Account, akOf) })
	if overState > 2 || at <= overState {
		t.Fatalf("state limit: oversized %v, exact %v allocations", overState, at)
	}
}

func TestDecoderCauses(t *testing.T) {
	_, err := ParseTerms([]byte{0xff})
	wantCause(t, err, ErrTerms, nil)
	_, err = decodeForm([]byte{0xff})
	wantCause(t, err, ErrForm, nil)
	_, err = decodePayload([]byte{0xff}, 1)
	wantCause(t, err, ErrSubmission, nil)
	// Terms that do not decode are reported as such, not as another request.
	r := create(t, opts(""))
	_, _, err = submitter(t, r.Link, "").Open([]byte{0xff}, r.Blob)
	if !errors.Is(err, ErrTerms) || errors.Is(err, errMismatch) {
		t.Fatalf("undecodable terms: %v", err)
	}
	other := create(t, opts(""))
	_, _, err = submitter(t, r.Link, "").Open(other.Terms, other.Blob)
	if !errors.Is(err, errMismatch) {
		t.Fatalf("other request: %v", err)
	}
}

// formOfSize returns a valid form with public key pk whose encoding is exactly n bytes (n a multiple of PadBlock).
func formOfSize(t *testing.T, pk []byte, n int) []byte {
	t.Helper()
	for l := 1; l <= MaxPurpose; l++ {
		b, err := encodeFormNoLimit(pk, strings.Repeat("p", l), bigFields()[:MaxFields-1])
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == n {
			return b
		}
	}
	t.Fatalf("no form of %d bytes", n)
	return nil
}

// encodeFormNoLimit is encodeForm without the size limit (to build forms at and beyond it).
func encodeFormNoLimit(pk []byte, purpose string, fields []Field) ([]byte, error) {
	if err := checkForm(purpose, fields); err != nil {
		return nil, err
	}
	w := formWire{V: Version, KEM: KEMX25519, PK: pk, Purpose: purpose, Fields: fields, Pad: []byte{}}
	w.Pad = make([]byte, padLen(len(must(cbor.Marshal(w)))))
	return cbor.Marshal(w)
}

func TestFormSizeLimit(t *testing.T) {
	pk := crypto.GenerateRequestKey().Public()
	exact := formOfSize(t, pk, MaxForm)
	if _, err := decodeForm(exact); err != nil {
		t.Fatalf("form of exactly the limit: %v", err)
	}
	over := formOfSize(t, pk, MaxForm+PadBlock)
	_, err := decodeForm(over)
	if err != ErrForm { //nolint:errorlint // the size guard returns the bare sentinel
		t.Fatalf("oversized form: %v", err)
	}
	// encodeForm accepts exactly the limit.
	var w formWire
	if err := cbor.Unmarshal(exact, &w); err != nil {
		t.Fatal(err)
	}
	b, err := encodeForm(pk, w.Purpose, w.Fields)
	if err != nil || len(b) != MaxForm {
		t.Fatalf("encode at the limit: %d %v", len(b), err)
	}
	// The submitter: an authentic blob of a form of exactly the limit opens; one beyond it is refused before
	// decrypting (ErrIntegrity), although its pin matches and the decoder would have said ErrForm.
	l, terms, blob := sealForm(t, exact)
	if _, _, err := submitter(t, l, "").Open(terms, blob); err != nil {
		t.Fatalf("blob of exactly the limit: %v", err)
	}
	l, terms, blob = sealForm(t, over)
	_, _, err = submitter(t, l, "").Open(terms, blob)
	if err != ErrIntegrity { //nolint:errorlint // the size guard returns the bare sentinel
		t.Fatalf("oversized blob: %v", err)
	}
}

func TestPayloadSizeLimit(t *testing.T) {
	r := create(t, opts(""))
	s := submitter(t, r.Link, "")
	if _, _, err := s.Open(r.Terms, r.Blob); err != nil {
		t.Fatal(err)
	}
	in := inbox(t, r)
	// Two values that pad to exactly MaxPayload.
	var enc, ct []byte
	for n := MaxValue; n > 0; n-- {
		values := []string{strings.Repeat("a", MaxValue), strings.Repeat("b", n)}
		b, err := encodePayload(values, 2)
		if err != nil {
			continue
		}
		if len(b) != MaxPayload {
			t.Fatalf("largest payload is %d bytes", len(b))
		}
		if enc, ct, err = s.Seal(values); err != nil {
			t.Fatal(err)
		}
		break
	}
	if len(ct) != MaxCiphertext {
		t.Fatalf("ciphertext %d", len(ct))
	}
	if _, err := in.Open(enc, ct); err != nil {
		t.Fatalf("payload of exactly the limit: %v", err)
	}
	// An authentic ciphertext of a larger, otherwise valid payload is refused before decrypting.
	w := payloadWire{V: 1, Values: []string{"a", "b"}, Pad: make([]byte, MaxPayload)}
	big, _ := cbor.Marshal(w)
	e, c, err := crypto.RequestSeal(in.form.Key, submitInfo(in.id), in.pin[:], big)
	if err != nil {
		t.Fatal(err)
	}
	_, err = in.Open(e, c)
	if err != ErrSubmission { //nolint:errorlint // the size guard returns the bare sentinel
		t.Fatalf("oversized payload: %v", err)
	}
	// More values than fields.
	more, _ := cbor.Marshal(payloadWire{V: 1, Values: []string{"a", "b", "c"}, Pad: []byte{}})
	e, c, _ = crypto.RequestSeal(in.form.Key, submitInfo(in.id), in.pin[:], more)
	_, err = in.Open(e, c)
	wantErr(t, err, ErrSubmission)
	// A submission that does not open carries the HPKE failure.
	_, err = in.Open(flip(enc, 0), ct)
	wantCause(t, err, ErrSubmission, crypto.ErrAuth)
}

func TestStateCauses(t *testing.T) {
	r := create(t, opts(""))
	var sw storedWire
	if err := cbor.Unmarshal(r.State, &sw); err != nil {
		t.Fatal(err)
	}
	ad, _ := cbor.Marshal(stateAD{Account: testOwner.Account[:], AKEpoch: sw.AKEpoch, Request: r.Link.ID[:]})
	pt, _ := crypto.Unwrap(testOwner.AK, labelState, ad, sw.Wrapped)
	var st stateWire
	if err := cbor.Unmarshal(pt, &st); err != nil {
		t.Fatal(err)
	}
	mutState := func(mut func(*stateWire)) []byte {
		c := st
		mut(&c)
		return wrapState(t, r.Link.ID, c, testOwner.Epoch)
	}
	tests := map[string]struct {
		stored []byte
		cause  error
	}{
		"stored not CBOR": {[]byte{0xff}, nil},
		"other account":   {wrapStateFor(t, [IDSize]byte{8}, r.Link.ID, st), crypto.ErrAuth},
		"state not CBOR":  {wrapState(t, r.Link.ID, "x", testOwner.Epoch), nil},
		"short key":       {mutState(func(s *stateWire) { s.SK = s.SK[:31] }), crypto.ErrKeySize},
		"bad terms":       {mutState(func(s *stateWire) { s.Terms = []byte{0xff} }), ErrTerms},
		"bad form":        {mutState(func(s *stateWire) { s.Form = []byte{0xff} }), ErrForm},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := OpenState(tc.stored, r.Link.ID, testOwner.Account, akOf)
			wantCause(t, err, ErrState, tc.cause)
		})
	}
	// A lookup that reports the epoch as not held is never used, even if it hands out a key.
	lying := func(uint64) (crypto.Secret, bool) { return testOwner.AK, false }
	_, err := OpenState(r.State, r.Link.ID, testOwner.Account, lying)
	wantErr(t, err, ErrState)
}

// wrapStateFor wraps st for another account (a server that hands one account's state to another).
func wrapStateFor(t *testing.T, account, id [IDSize]byte, st stateWire) []byte {
	t.Helper()
	pt, _ := cbor.Marshal(st)
	ad, _ := cbor.Marshal(stateAD{Account: account[:], AKEpoch: testOwner.Epoch, Request: id[:]})
	w, err := crypto.Wrap(testOwner.AK, labelState, ad, pt)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := cbor.Marshal(storedWire{AKEpoch: testOwner.Epoch, Wrapped: w})
	return b
}

func TestKnownLabels(t *testing.T) {
	a := []byte("access")
	if Verifier(a) != crypto.Hash([]byte("symbolon/v1/request-access"), a) {
		t.Fatal("verifier label")
	}
	id := [IDSize]byte{1}
	if !bytes.Equal(submitInfo(id), append([]byte("symbolon/v1/request"), id[:]...)) {
		t.Fatal("submission info")
	}
	if byteStringHeader(1000) != 3 {
		t.Fatal("header of a long pad")
	}
}
