package tpm2

import (
	"testing"

	gotpm "github.com/google/go-tpm/tpm2"
)

// FuzzResponses feeds arbitrary bytes as the TPM's answer to one command of Seal, Unseal or ReadProperties, the
// others answered well-formed by the fake TPM: go-tpm's parsing and this package's checks must refuse what does not
// fit and never panic or read beyond the answer.
func FuzzResponses(f *testing.F) {
	seed := newFakeTPM()
	f.Add(uint8(1), errorResponse(0x101))
	f.Add(uint8(2), seed.respond(gotpm.TPMCCCreatePrimary, nil))
	f.Add(uint8(3), seed.respond(gotpm.TPMCCStartAuthSession, nil))
	f.Add(uint8(3), seed.respond(gotpm.TPMCCLoad, nil))
	f.Add(uint8(1), response(0, nil, capability(uint32(gotpm.TPMCapTPMProperties), 1, ptManufacturer, 1), false))
	f.Fuzz(func(t *testing.T, at uint8, data []byte) {
		ft := newFakeTPM()
		n := int(at%10) + 1
		ft.answer = func(i int, _ gotpm.TPMCC, _ []byte) []byte {
			if i == n {
				return data
			}
			return nil
		}
		_, _ = Seal(ft, testAuth, []byte("secret"))
		ft.sent = nil
		_, _ = Unseal(ft, sealedFake(ft), testAuth)
		ft.sent = nil
		_, _ = ReadProperties(ft)
		_ = checkSealedPublic(data)
	})
}
