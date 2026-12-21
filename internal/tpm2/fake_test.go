package tpm2

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"

	gotpm "github.com/google/go-tpm/tpm2"
)

// fakeTPM answers the commands of this package with well-formed responses as far as no session HMAC is needed:
// GetCapability, CreatePrimary (a real P-256 point, so that go-tpm can salt a session to it), StartAuthSession,
// Load, the policy commands and FlushContext. It cannot answer Create or Unseal successfully (that needs the
// session's HMAC; swtpm_test.go runs them end to end), only with a response code. Tests change single answers
// through answer to reach what a broken or malicious TPM would send.
type fakeTPM struct {
	perm  uint32            // TPM_PT_PERMANENT
	props map[uint32]uint32 // the other properties
	pub   []byte            // public area of the storage key
	// objName is the name Load returns.
	objName []byte
	// answer replaces the response of the n-th command (from 1) or of a command code; nil keeps the default.
	answer func(n int, cc gotpm.TPMCC, cmd []byte) []byte
	sent   []gotpm.TPMCC
}

func newFakeTPM() *fakeTPM {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pt := k.PublicKey().Bytes() // 0x04 ‖ x ‖ y
	tmpl := gotpm.ECCSRKTemplate
	tmpl.Unique = gotpm.NewTPMUPublicID(gotpm.TPMAlgECC, &gotpm.TPMSECCPoint{
		X: gotpm.TPM2BECCParameter{Buffer: pt[1:33]}, Y: gotpm.TPM2BECCParameter{Buffer: pt[33:]}})
	return &fakeTPM{
		props: map[uint32]uint32{ptManufacturer: 0x49424d00, ptLockoutCounter: 0, ptMaxAuthFail: 3,
			ptLockoutIntv: 1000, ptLockoutRecov: 1000},
		pub:     gotpm.Marshal(tmpl),
		objName: name(sealedPublic()),
	}
}

// sealedPublic is the public area of a sealed object of this package.
func sealedPublic() []byte {
	p := sealedTemplate()
	p.Unique = gotpm.NewTPMUPublicID(gotpm.TPMAlgKeyedHash, &gotpm.TPM2BDigest{Buffer: make([]byte, 32)})
	return gotpm.Marshal(p)
}

func (f *fakeTPM) Send(cmd []byte) ([]byte, error) {
	cc := gotpm.TPMCC(binary.BigEndian.Uint32(cmd[6:10]))
	f.sent = append(f.sent, cc)
	if f.answer != nil {
		if r := f.answer(len(f.sent), cc, cmd); r != nil {
			return r, nil
		}
	}
	return f.respond(cc, cmd), nil
}

// respond is the default answer to a command.
func (f *fakeTPM) respond(cc gotpm.TPMCC, cmd []byte) []byte {
	switch cc {
	case gotpm.TPMCCGetCapability:
		first := binary.BigEndian.Uint32(cmd[14:18])
		count := binary.BigEndian.Uint32(cmd[18:22])
		var kv []uint32
		for p := first; p < first+count; p++ {
			if p == ptPermanent {
				kv = append(kv, p, f.perm)
			} else if v, ok := f.props[p]; ok {
				kv = append(kv, p, v)
			}
		}
		return response(0, nil, capability(uint32(gotpm.TPMCapTPMProperties), uint32(len(kv)/2), kv...), false)
	case gotpm.TPMCCCreatePrimary:
		var p []byte
		p = b2(p, f.pub)
		p = b2(p, nil)                                 // creationData
		p = b2(p, nil)                                 // creationHash
		p = append(p, 0x80, 0x21, 0x40, 0, 0, 1, 0, 0) // creationTicket: tag, owner, empty digest
		p = b2(p, name(f.pub))
		return response(0, []uint32{0x80000000}, p, true)
	case gotpm.TPMCCStartAuthSession:
		return response(0, []uint32{0x03000000}, b2(nil, make([]byte, nonceSize)), false)
	case gotpm.TPMCCLoad:
		return response(0, []uint32{0x80000001}, b2(nil, f.objName), true)
	case gotpm.TPMCCPolicyAuthValue, gotpm.TPMCCPolicyCommandCode, gotpm.TPMCCFlushContext:
		return response(0, nil, nil, false)
	}
	return response(uint32(gotpm.TPMRCCommandCode), nil, nil, false)
}

// response builds a response; pw adds the response authorization of a password session.
func response(rc uint32, handles []uint32, params []byte, pw bool) []byte {
	tag := uint16(0x8001)
	var body []byte
	for _, h := range handles {
		body = binary.BigEndian.AppendUint32(body, h)
	}
	switch {
	case rc != 0:
		body = nil
	case pw:
		tag = 0x8002
		body = binary.BigEndian.AppendUint32(body, uint32(len(params)))
		body = append(body, params...)
		body = append(body, 0, 0, 1, 0, 0) // empty nonce, continueSession, empty HMAC
	default:
		body = append(body, params...)
	}
	r := binary.BigEndian.AppendUint16(nil, tag)
	r = binary.BigEndian.AppendUint32(r, uint32(10+len(body)))
	r = binary.BigEndian.AppendUint32(r, rc)
	return append(r, body...)
}

// capability builds the parameters of a GetCapability response.
func capability(c, n uint32, kv ...uint32) []byte {
	p := []byte{0}
	p = binary.BigEndian.AppendUint32(p, c)
	p = binary.BigEndian.AppendUint32(p, n)
	for _, v := range kv {
		p = binary.BigEndian.AppendUint32(p, v)
	}
	return p
}

func b2(p, v []byte) []byte {
	p = binary.BigEndian.AppendUint16(p, uint16(len(v)))
	return append(p, v...)
}

// errorResponse is a response with only a response code.
func errorResponse(rc uint32) []byte { return response(rc, nil, nil, false) }
