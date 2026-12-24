package devicelayer

import (
	"fmt"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// FileDevice is the device record, whose saved device state is sealed under its name.
const FileDevice = "device"

// labelState is the CAEAD label of the local files (07 CS-2).
const labelState = "client-state"

// fileAD is the associated data of a local file of a device (07 CS-2).
func fileAD(holder logs.ID, name string, counter uint64) []byte {
	ad, _ := cbor.Marshal(struct {
		Holder  logs.ID `cbor:"holder"`
		File    string  `cbor:"file"`
		Counter uint64  `cbor:"counter"`
	}{holder, name, counter}) // fixed types always encode
	return ad
}

// SealFile seals the content of a local file of the device holder under K_state (07 CS-2). counter is 0 for a file
// without a write counter of its own.
func SealFile(k crypto.Secret, holder logs.ID, name string, counter uint64, content []byte) []byte {
	ct, _ := crypto.CAEADSeal(k, labelState, fileAD(holder, name, counter), content) // a 32-byte key never fails
	return ct
}

// OpenFile opens what SealFile sealed.
func OpenFile(k crypto.Secret, holder logs.ID, name string, counter uint64, sealed []byte) ([]byte, error) {
	return crypto.CAEADOpen(k, labelState, fileAD(holder, name, counter), sealed)
}

// SealSaved seals an encoded account.Saved under KEK_dev (07 CS-12).
func SealSaved(kek crypto.Secret, authority logs.ID, saved []byte) []byte {
	return SealFile(kek, authority, FileDevice, 0, saved)
}

// OpenSaved opens and decodes a sealed saved state of authority; it must name that authority.
func OpenSaved(kek crypto.Secret, authority logs.ID, sealed []byte) (*account.Saved, error) {
	pt, err := OpenFile(kek, authority, FileDevice, 0, sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: the device state does not open with this platform secret", account.ErrSaved)
	}
	s, err := account.DecodeSaved(pt)
	if err != nil {
		return nil, err
	}
	if s.Authority != authority {
		return nil, account.ErrSaved
	}
	return s, nil
}

// AuthorityKeys unwraps the device authority seed (DV-1) for the server sign-in.
func AuthorityKeys(kek crypto.Secret, s *account.Saved) (*crypto.AuthorityKeys, error) {
	ad, _ := cbor.Marshal(struct {
		Authority logs.ID `cbor:"authority"`
	}{s.Authority})
	keys, err := crypto.UnwrapAuthority(kek, "authority", ad, s.Local.AuthorityWrap)
	if err != nil {
		return nil, fmt.Errorf("%w: the device keys do not open with this platform secret", account.ErrSaved)
	}
	return keys, nil
}

// RecoveryEnvelopes keys served AK envelopes by the entry they name and their recipient (AK-3); envelopes without a log
// position, with a recipient that is no kid or naming an entry beyond the log are left out.
func RecoveryEnvelopes(l *logs.AccountLog, served []sync.Envelope) account.Envelopes {
	envs := account.Envelopes{}
	for _, env := range served {
		if env.LogSeq == nil || len(env.Recipient) != crypto.KidSize {
			continue
		}
		if en, ok := l.Entry(*env.LogSeq); ok {
			envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: crypto.Kid(env.Recipient)}] = env.Payload
		}
	}
	return envs
}
