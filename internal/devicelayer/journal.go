package devicelayer

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Journal of a rotation (05 §18 RB-4 for a process that may die): before a device uploads a rotation (removing a
// device, completing a recovery, completing a pending rotation) it stores the new saved device state and the
// operation's output. If the upload breaks off after the rotate entry reached the server, the device would
// otherwise have lost the new AK (no other authority delivers it to the device that rotated). The next run restores
// with the journal's state when the server holds the rotation, uploads the rest of the output again (envelopes and
// wraps get new ids, personal-vault entries the server already holds are skipped) and re-anchors (AN-2).
const FileJournal = "journal"

// ErrJournal: the journal does not decode. Running without it could restore the state from before an interrupted
// rotation, so it is an error, not "no journal".
var ErrJournal = errors.New("the journal does not decode")

// Journal is the stored journal of an operation.
type Journal struct {
	V         uint64        `cbor:"v"`
	Saved     []byte        `cbor:"saved"`
	Account   [][]byte      `cbor:"account"`
	Vault     [][]byte      `cbor:"vault"`
	Envelopes []JournalEnv  `cbor:"envelopes"`
	Blobs     []JournalBlob `cbor:"blobs"`
}

// JournalEnv is a journalled envelope.
type JournalEnv struct {
	Entry     logs.Hash  `cbor:"entry"`
	Recipient crypto.Kid `cbor:"recipient"`
	Bytes     []byte     `cbor:"bytes"`
}

// JournalBlob is a journalled blob (wrap).
type JournalBlob struct {
	Kind  string    `cbor:"kind"`
	Ref   logs.Hash `cbor:"ref"`
	Bytes []byte    `cbor:"bytes"`
	Vault logs.ID   `cbor:"vault"`
	Epoch uint64    `cbor:"epoch"`
}

// WriteJournal stores the journal of an operation whose output is about to be uploaded.
func (s *Session) WriteJournal(out *account.Output) error {
	j := JournalOf(out)
	j.Saved = s.Seal(s.D.Saved().Encode())
	raw, _ := cbor.Marshal(j) // fixed types always encode
	return s.Files.Save(FileJournal, raw)
}

// JournalOf encodes an operation's output as a journal without a saved state (the desktop app's setup journal keeps
// a new account's output until the server has it, 05 §1.1).
func JournalOf(out *account.Output) Journal {
	j := Journal{V: 1, Account: encodeAll(out.Account), Vault: encodeAll(out.Vault), Envelopes: []JournalEnv{},
		Blobs: []JournalBlob{}}
	for _, e := range out.Envelopes {
		j.Envelopes = append(j.Envelopes, JournalEnv{Entry: e.Entry, Recipient: e.Recipient, Bytes: e.Bytes})
	}
	for _, b := range out.Blobs {
		j.Blobs = append(j.Blobs, JournalBlob{Kind: b.Kind, Ref: b.Ref, Bytes: b.Bytes, Vault: b.Vault, Epoch: b.Epoch})
	}
	return j
}

// ClearJournal removes the journal after the operation completed (an empty file means none).
func (s *Session) ClearJournal() error { return s.Files.Save(FileJournal, []byte{}) }

func encodeAll(es []*logs.Entry) [][]byte {
	out := make([][]byte, 0, len(es))
	for _, e := range es {
		out = append(out, e.Encode())
	}
	return out
}

// LoadJournal returns the stored journal, or nil.
func LoadJournal(files sync.Store) (*Journal, error) {
	raw, err := files.Load(FileJournal)
	if errors.Is(err, sync.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var j Journal
	if err := cbor.Unmarshal(raw, &j); err != nil {
		return nil, ErrJournal
	}
	return &j, nil
}

// DecodeEntries decodes log entries.
func DecodeEntries(raw [][]byte) ([]*logs.Entry, error) {
	out := make([]*logs.Entry, 0, len(raw))
	for _, b := range raw {
		en, err := logs.Decode(b)
		if err != nil {
			return nil, err
		}
		out = append(out, en)
	}
	return out, nil
}

// Output rebuilds the operation's output from the journal.
func (j *Journal) Output() (*account.Output, error) {
	acct, err := DecodeEntries(j.Account)
	if err != nil {
		return nil, err
	}
	vault, err := DecodeEntries(j.Vault)
	if err != nil {
		return nil, err
	}
	out := &account.Output{Account: acct, Vault: vault}
	for _, e := range j.Envelopes {
		out.Envelopes = append(out.Envelopes, account.Envelope{Entry: e.Entry, Recipient: e.Recipient, Bytes: e.Bytes})
	}
	for _, b := range j.Blobs {
		out.Blobs = append(out.Blobs, account.Blob{Kind: b.Kind, Ref: b.Ref, Bytes: b.Bytes, Vault: b.Vault, Epoch: b.Epoch})
	}
	return out, nil
}

// RestoreWithJournal restores the device with the journal's saved state if the server holds the journalled
// rotation, else with the regular saved state. It reports whether the journal applies. open opens a sealed saved
// state (the journal's is sealed like the device record's, 07 CS-12). A device that its record names unconfirmed stays
// so: the journal is from before the client state was lost (07 CS-23) and does not bring the confirmation back.
func RestoreWithJournal(l *logs.AccountLog, saved *account.Saved, j *Journal, o account.Options,
	open func(sealed []byte) (*account.Saved, error)) (*account.Device, bool, error) {
	if j != nil {
		js, err := open(j.Saved)
		if err == nil {
			if saved.Status == account.StatusUnconfirmed {
				js.Status = account.StatusUnconfirmed
			}
			if d, err := account.Restore(l, js, o); err == nil {
				return d, true, nil
			}
		}
	}
	d, err := account.Restore(l, saved, o)
	return d, false, err
}

// resume uploads what a journalled operation did not upload yet: the envelopes and wraps, and the personal-vault
// entries the server does not hold. The account entries are all on the server: the journal applies only if the
// account log holds the journalled rotate entry (RestoreWithJournal), and the entries before it are chained into it.
func (s *Session) resume(ctx context.Context, j *Journal) error {
	out, err := j.Output()
	if err != nil {
		return err
	}
	out.Account = nil
	pv := s.Personal()
	// Without the journalled personal-vault rotate the log ends with entries of the superseded identity (anchor
	// pending, AN-1); then none of the journalled vault entries is on the server yet.
	if err := s.Eng.SyncVaultLog(ctx, pv); err != nil {
		if !errors.Is(err, logs.ErrAnchorPending) {
			return err
		}
	}
	var vault []*logs.Entry
	for _, e := range out.Vault {
		if _, ok := s.Eng.VaultLog(pv).Find(e.Hash()); !ok {
			vault = append(vault, e)
		}
	}
	if !logs.PersonalRotationPending(s.D.Log(), s.Eng.VaultLog(pv)) {
		vault = nil // another device completed the personal vault's rotate in the meantime (05 RB-6, LoadKeyring)
	}
	if s.D.Status() != account.StatusConfirmed && vault != nil {
		// 07 UC-2, CS-23: this device lost its state since. It hands out the new AK, which it alone holds; the personal
		// vault's rotate is up to the first confirmed device, this one included (05 RB-6, LoadKeyring).
		s.Notice("the personal vault's part of the rotation waits for a confirmed device")
		vault = nil
	}
	out.Vault = vault
	if err := s.Eng.Publish(ctx, out); err != nil {
		return err
	}
	if err := s.Save(); err != nil {
		return err
	}
	return s.ClearJournal()
}

// SettleJournal finishes a journal found at startup (applied: resume; the caller re-anchors after its refresh). One
// that does not apply is dropped only when the served account log (the device's) proves that its rotation can never
// reach it: another entry at a journalled position. A log that does not reach the journalled entries (a rollback, a
// lagging replica) or holds them while the journal's state did not restore keeps the journal for a later run:
// dropping it would lose the new AK once the rotation is served again (RB-4). Entries that do not decode are an error.
func (s *Session) SettleJournal(ctx context.Context, j *Journal, applied bool) error {
	if applied {
		if err := s.recoverResolution(ctx, j); err != nil {
			return err
		}
		s.Notice("an interrupted rotation is completed")
		return s.resume(ctx, j)
	}
	if j == nil {
		return nil
	}
	entries, err := DecodeEntries(j.Account)
	if err != nil {
		return err
	}
	if !superseded(s.D.Log(), entries) {
		s.Notice("an interrupted rotation is not on the server's account log; the journal is kept for the next run")
		return nil
	}
	return s.ClearJournal()
}

// recoverResolution records the switch of a journalled fork resolution of this device (05 §5, OI-271): the device
// was restored from the journal's state against the served log (ResolutionLog), but the process stopped before the
// state write that records the switch. A journal without a resolve-fork needs nothing.
func (s *Session) recoverResolution(ctx context.Context, j *Journal) error {
	entries, err := DecodeEntries(j.Account)
	if err != nil {
		return err
	}
	if resolveFork(entries) == nil {
		return nil
	}
	return s.Eng.RecoverResolution(ctx, entries)
}

// resolveFork returns the journalled resolve-fork entry, or nil.
func resolveFork(entries []*logs.Entry) *logs.Entry {
	for _, e := range entries {
		if e.Type == logs.TypeResolveFork {
			return e
		}
	}
	return nil
}

// ResolutionLog returns the served account log to restore the device from when the journal holds a fork resolution
// of this device that reached the server while the client state still stands on the abandoned branch (05 §5, RB-4,
// OI-271): the state holds the kept positions of that resolution (sync.Recovers, 07 CS-13a) and the served log
// validates from genesis and holds every journalled account entry. ok is false otherwise (no journal, no resolution
// of the abandoned branch in it, or one the server does not hold); the caller then chooses the log as before
// (AccountLog), and the journal is kept (SettleJournal).
func ResolutionLog(ctx context.Context, t sync.Transport, acct logs.ID, st *sync.ClientState, j *Journal) (
	*logs.AccountLog, bool, error) {
	if j == nil {
		return nil, false, nil
	}
	entries, err := DecodeEntries(j.Account)
	if err != nil {
		return nil, false, err
	}
	rf := resolveFork(entries)
	if rf == nil || !sync.Recovers(st, rf) {
		return nil, false, nil
	}
	l, err := FetchAccountLog(ctx, t, acct)
	if err != nil {
		return nil, false, err
	}
	for _, e := range entries {
		if l.Contains(e.Ref()) != nil {
			return nil, false, nil
		}
	}
	return l, true, nil
}

// superseded reports whether a log holds another entry than a journalled one at its position (no journalled entries:
// nothing to keep). The first position the log does not reach, or the end of the journalled entries, means no.
func superseded(l *logs.AccountLog, journalled []*logs.Entry) bool {
	if len(journalled) == 0 {
		return true
	}
	for _, e := range journalled {
		served, ok := l.Entry(e.Seq)
		if !ok {
			return false
		}
		if served.Hash() != e.Hash() {
			return true
		}
	}
	return false
}
