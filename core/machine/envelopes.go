package machine

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// The TK envelopes of later vault-log entries (MS-7). A grant carries the keys of every epoch up to its own; each
// rotation of the vault gives the machine another envelope with the key of the new epoch (03 VL-5). The machine keeps
// them in a file per vault next to its state, not in the state, whose strict decoder in earlier versions would refuse a
// new field.

// received is a TK envelope and the grant or rotate that references it.
type received struct {
	Entry    logs.Hash `cbor:"entry"`
	Envelope []byte    `cbor:"envelope"`
}

func receivedKey(r received) []byte { return r.Entry[:] }

type envelopeList struct {
	V         uint64     `cbor:"v"`
	Envelopes []received `cbor:"envelopes"`
}

// envelopesName returns the store file name of a vault's received envelopes.
func envelopesName(vault logs.ID) string { return "envelopes-" + hex.EncodeToString(vault[:]) }

func envelopesAD(holder, vault logs.ID) []byte {
	return must(cbor.Marshal(stateAD{Holder: holder, File: envelopesName(vault)}))
}

// sealEnvelopes encrypts the envelopes of a vault under K_state (CS-2).
func sealEnvelopes(key crypto.Secret, holder, vault logs.ID, list []received) []byte {
	return must(crypto.CAEADSeal(key, labelState, envelopesAD(holder, vault),
		must(cbor.Marshal(envelopeList{V: formatVersion, Envelopes: list}))))
}

// openEnvelopes decrypts and decodes the stored envelopes of a vault, sorted by entry. Failures are ErrState.
func openEnvelopes(key crypto.Secret, holder, vault logs.ID, b []byte) ([]received, error) {
	if len(b) > MaxStateFile {
		return nil, ErrState
	}
	pt, err := crypto.CAEADOpen(key, labelState, envelopesAD(holder, vault), b)
	if err != nil {
		return nil, ErrState
	}
	var l envelopeList
	if err := cbor.Unmarshal(pt, &l); err != nil {
		return nil, ErrState
	}
	if l.V != formatVersion {
		return nil, ErrState
	}
	if !sortedIDs(l.Envelopes, receivedKey) {
		return nil, ErrState
	}
	return l.Envelopes, nil
}

// stored returns the envelopes the machine keeps for a vault. A file that is absent or does not open counts as none:
// the server has the envelopes, and the vault log decides about each of them again.
func (m *Machine) stored(vault logs.ID) []received {
	b, _ := m.store.Load(envelopesName(vault)) // nil if it fails, which does not open
	list, _ := openEnvelopes(m.key, m.id.id, vault, b)
	return list
}

// take adds the keys of an envelope that the server delivered to the engine's keyring if it opens against the entry of
// the validated vault log that it names (VL-6: a grant or rotate for this machine with the envelope's hash, signed by
// an admin, tk_commit). The position is a hint; without an entry there the envelope is ErrUnknownVault.
func (m *Machine) take(e *sync.Engine, vl *logs.VaultLog, env sync.Envelope) (*received, error) {
	if env.LogSeq == nil {
		return nil, ErrUnknownVault
	}
	en, ok := vl.Entry(*env.LogSeq)
	if !ok {
		return nil, ErrUnknownVault
	}
	r := &received{Entry: en.Hash(), Envelope: env.Payload}
	if err := e.Keys().AddEnvelope(vl, m.id.keys, m.id.id, r.Entry, r.Envelope); err != nil {
		return nil, err
	}
	return r, nil
}

// renew asks the server once for the machine's envelopes of a vault and returns list with those that open; the others
// are ignored.
func (m *Machine) renew(ctx context.Context, t sync.Transport, e *sync.Engine, vl *logs.VaultLog,
	list []received) ([]received, error) {
	envs, err := t.GetVaultEnvelopes(ctx, vl.Vault(), 0)
	if err != nil {
		return nil, err
	}
	for _, env := range envs {
		if r, err := m.take(e, vl, env); err == nil {
			list = upsert(list, *r, receivedKey)
		}
	}
	return list, nil
}

// missesKey reports whether a revision did not open for want of the vault key of its epoch.
func missesKey(err error) bool { return errors.Is(err, sync.ErrNoKey) }

// content syncs the heads and items of a vault whose log is synced and returns its head and secrets. If a revision
// needs a key that neither the grant nor the stored envelopes (list) give, the vault was rotated since: the machine
// fetches its envelopes once, tries again and keeps them. ErrNoEnvelope if the key is still missing.
func (m *Machine) content(ctx context.Context, t sync.Transport, e *sync.Engine, vl *logs.VaultLog,
	list []received) (sync.HeadRef, []Secret, error) {
	head, secrets, err := m.read(ctx, e, vl.Vault())
	if !missesKey(err) {
		return head, secrets, err
	}
	if list, err = m.renew(ctx, t, e, vl, list); err != nil {
		return head, nil, err
	}
	head, secrets, err = m.read(ctx, e, vl.Vault())
	if missesKey(err) {
		return head, nil, ErrNoEnvelope
	}
	if err != nil {
		return head, nil, err
	}
	return head, secrets, m.store.Save(envelopesName(vl.Vault()), sealEnvelopes(m.key, m.id.id, vl.Vault(), list))
}

// read syncs the heads and items of a vault and collects its secrets.
func (m *Machine) read(ctx context.Context, e *sync.Engine, vault logs.ID) (sync.HeadRef, []Secret, error) {
	if _, err := e.SyncVault(ctx, vault); err != nil {
		return sync.HeadRef{}, nil, err
	}
	return m.collect(e, vault)
}
