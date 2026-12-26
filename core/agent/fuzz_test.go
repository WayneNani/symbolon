package agent

import (
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
)

// FuzzDecodeRequest: the request decoder never panics on a padded payload, and whatever it accepts is in range and re-encodes to the
// same bytes (canonical form).
func FuzzDecodeRequest(f *testing.F) {
	r := &Request{V: Version, Account: logs.ID{1}, Agent: logs.ID{2}, Request: logs.ID{3}, Handle: "forgejo",
		Hosts: []string{"api.example.org"}, Mode: ModeProxy, Window: 300, Purpose: "deploy", Created: 1}
	f.Add(r.Encode())
	f.Add([]byte{0xa0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= RequestPayload {
			return
		}
		got, err := decodeRequest(pad(b, RequestPayload))
		if err != nil {
			return
		}
		if !got.valid() {
			t.Fatal("accepted an invalid request")
		}
		if string(got.Encode()) != string(b) {
			t.Fatal("accepted a non-canonical encoding")
		}
	})
}

// FuzzDecodeDecision: the decision decoder never panics and accepts only canonical encodings.
func FuzzDecodeDecision(f *testing.F) {
	d := Decision{V: Version, HintKey: testHintKey, Decision: Approve, Value: []byte("v"), Window: 60, Approver: logs.ID{1}, At: 1}
	f.Add(must(cbor.Marshal(d)))
	d = Decision{V: Version, HintKey: testHintKey, Decision: Deny, Approver: logs.ID{1}, At: 1}
	f.Add(must(cbor.Marshal(d)))
	d = Decision{V: Version, HintKey: testHintKey, Decision: Approve, Value: []byte("123456"), Window: 30, TOTP: true, Approver: logs.ID{1},
		At: 1}
	f.Add(must(cbor.Marshal(d)))
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= DecisionPayload {
			return
		}
		got, err := decodeDecision(pad(b, DecisionPayload))
		if err != nil {
			return
		}
		if string(must(cbor.Marshal(got))) != string(b) {
			t.Fatal("accepted a non-canonical encoding")
		}
		_ = got.check(&Request{Window: 300})
		_ = got.check(&Request{Window: 300, Mode: ModePlain})
	})
}
