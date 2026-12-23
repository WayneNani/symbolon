package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/sync"
)

// Account deletion, server-side export and the audit view of vault admins (spec/05 §15, PrivacyService). Nothing
// the server returns here is trusted beyond showing it: blockers, exports and audit records are server claims
// (AD-9, AU-6).

// labelDeletion is the signature label of an account-deletion request (spec/05 §15.1 AD-1).
const labelDeletion = "account-delete"

// ErrBlocked: the account cannot be deleted now: it is the only admin of a vault with other members or the only
// owner of an org with other admitted members (AD-4). Hand them over first.
const ErrBlocked Error = "client: the account is the only admin or owner of a shared vault or org"

// ErrDeletionWait: this device or passkey was registered less than 7 days ago and may not delete the account yet
// (AD-1). The error is a *DeletionWaitError with the time the server names.
const ErrDeletionWait Error = "client: this device was added less than 7 days ago and cannot delete the account yet"

// DeletionWaitError is ErrDeletionWait with the time from which the server accepts the deletion, for display only.
type DeletionWaitError struct {
	From time.Time
	err  error
}

// Error implements the error interface.
func (e *DeletionWaitError) Error() string {
	return fmt.Sprintf("%s: possible from %s", ErrDeletionWait, e.From.Format(time.RFC3339))
}

// Is makes a DeletionWaitError match ErrDeletionWait.
func (e *DeletionWaitError) Is(target error) bool { return target == ErrDeletionWait }

// Unwrap returns the refusal (sync.ErrForbidden and the Connect error).
func (e *DeletionWaitError) Unwrap() error { return e.err }

// deletionRefusal names the refusal of an authority that is too young; every other error is returned unchanged.
func deletionRefusal(err error) error {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return err
	}
	for _, d := range ce.Details() {
		v, derr := d.Value()
		if derr != nil {
			continue
		}
		if w, ok := v.(*symbolonv1.DeletionNotYet); ok {
			return &DeletionWaitError{From: w.GetAllowedFrom().AsTime(), err: err}
		}
	}
	return err
}

// DeletionBlocker is a vault or org that keeps the account from being deleted.
type DeletionBlocker struct {
	Org     bool // an org; otherwise a vault
	ID      sync.ID
	Members uint32 // other members
}

// deletionMsg is the message an account-deletion signature covers (AD-1).
type deletionMsg struct {
	V         uint64 `cbor:"v"`
	Server    string `cbor:"server"`
	Account   []byte `cbor:"account"`
	Authority []byte `cbor:"authority"`
	Challenge []byte `cbor:"challenge"`
	Handle    string `cbor:"handle"`
}

// DeleteAccount deletes the session's account irreversibly (AD-1…AD-3): it asks for a challenge for the session's
// authority, signs the deletion request over handle with the session's signer and sends it. handle must be the
// account's handle as the user typed it. While blockers exist it returns them with ErrBlocked and deletes nothing;
// blockers that appear after the challenge are ErrBlocked without a list. A session of an authority registered less
// than 7 days ago gets ErrDeletionWait.
func (s *Session) DeleteAccount(ctx context.Context, handle string) ([]DeletionBlocker, error) {
	s.mu.Lock()
	account, authority, signer := s.account, s.authority, s.signer
	s.mu.Unlock()
	if signer == nil {
		return nil, ErrUnauthenticated
	}
	begin, err := unary(ctx, s, s.svc.privacy.BeginAccountDeletion,
		&symbolonv1.BeginAccountDeletionRequest{AuthorityId: authority[:]})
	if err != nil {
		return nil, deletionRefusal(err)
	}
	blockers, err := deletionBlockers(begin.GetBlockers())
	if err != nil {
		return nil, err
	}
	if len(blockers) > 0 {
		return blockers, ErrBlocked
	}
	challenge := begin.GetChallenge()
	if len(challenge) != 32 {
		return nil, ErrProtocol
	}
	msg := must(cbor.Marshal(deletionMsg{V: 1, Server: s.c.origin, Account: account[:], Authority: authority[:],
		Challenge: challenge, Handle: handle}))
	sig, err := signer.Sign(labelDeletion, msg)
	if err != nil {
		return nil, err
	}
	_, err = unary(ctx, s, s.svc.privacy.DeleteAccount, &symbolonv1.DeleteAccountRequest{
		ChallengeId: begin.GetChallengeId(), Signature: sig.Bytes()})
	if errors.Is(err, sync.ErrSequence) { // FAILED_PRECONDITION: a blocker appeared after the challenge
		return nil, fmt.Errorf("%w: %w", ErrBlocked, err)
	}
	return nil, err
}

var blockerOrg = map[symbolonv1.DeletionBlockerKind]bool{
	symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_VAULT: false,
	symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_ORG:   true,
}

func deletionBlockers(in []*symbolonv1.DeletionBlocker) ([]DeletionBlocker, error) {
	out := make([]DeletionBlocker, 0, len(in))
	for _, b := range in {
		org, known := blockerOrg[b.GetKind()]
		if !known {
			return nil, ErrProtocol
		}
		id, err := toID(b.GetId())
		if err != nil {
			return nil, err
		}
		out = append(out, DeletionBlocker{Org: org, ID: id, Members: b.GetMembers()})
	}
	return out, nil
}

// ExportServerData returns the account's server-side metadata as the server reports it: one JSON document of
// format "symbolon-server-export" (EX-1). A document that is not JSON is ErrProtocol.
func (s *Session) ExportServerData(ctx context.Context) ([]byte, error) {
	res, err := unary(ctx, s, s.svc.privacy.ExportAccountData, &symbolonv1.ExportAccountDataRequest{})
	if err != nil {
		return nil, err
	}
	doc := res.GetDocument()
	if !json.Valid(doc) {
		return nil, ErrProtocol
	}
	return doc, nil
}

// AuditRecord is one access record of a vault as the server reports it (AU-1). Zero ids are absent.
type AuditRecord struct {
	Cursor    uint64
	At        time.Time
	Account   sync.ID
	Authority sync.ID
	Machine   sync.ID
	Kind      string // "item", "vault-envelope", "machine-envelope", "attachment-chunk" or "unknown"
	Object    sync.ID
	Number    *uint64 // revision or chunk index
}

var auditKinds = map[symbolonv1.AuditObjectKind]string{
	symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_ITEM:             "item",
	symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_VAULT_ENVELOPE:   "vault-envelope",
	symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_MACHINE_ENVELOPE: "machine-envelope",
	symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_ATTACHMENT_CHUNK: "attachment-chunk",
}

const auditPage = 256

// VaultAudit returns at most limit access records of a vault, newest first (AU-4). Only the vault's admins may
// read them (sync.ErrForbidden otherwise).
func (s *Session) VaultAudit(ctx context.Context, vault sync.ID, limit int) ([]AuditRecord, error) {
	var out []AuditRecord
	var before uint64
	for len(out) < limit {
		res, err := unary(ctx, s, s.svc.privacy.GetVaultAudit, &symbolonv1.GetVaultAuditRequest{VaultId: vault[:],
			BeforeCursor: before, PageSize: int32(min(limit-len(out), auditPage))}) //nolint:gosec // G115: at most auditPage
		if err != nil {
			return nil, err
		}
		next := before
		for _, r := range res.GetRecords() {
			rec, err := auditRecord(r, next)
			if err != nil {
				return nil, err
			}
			out = append(out, rec)
			next = rec.Cursor
		}
		again, err := more(res.GetHasMore(), len(res.GetRecords()), true)
		if err != nil {
			return nil, err
		}
		if !again {
			break
		}
		before = next
	}
	return out[:min(len(out), limit)], nil
}

// auditRecord converts a record; its cursor must lie below the previous one (before, 0 for none): pages go from
// the newest to the oldest record and never repeat one.
func auditRecord(r *symbolonv1.AuditRecord, before uint64) (AuditRecord, error) {
	if r.GetCursor() == 0 {
		return AuditRecord{}, ErrProtocol
	}
	if before > 0 {
		if r.GetCursor() >= before {
			return AuditRecord{}, ErrProtocol
		}
	}
	rec := AuditRecord{Cursor: r.GetCursor(), At: r.GetAt().AsTime(), Kind: auditKinds[r.GetKind()], Number: r.Number}
	if rec.Kind == "" {
		rec.Kind = "unknown"
	}
	ids := []struct {
		dst *sync.ID
		src []byte
	}{{&rec.Account, r.GetAccountId()}, {&rec.Authority, r.GetAuthorityId()}, {&rec.Machine, r.GetMachineId()},
		{&rec.Object, r.GetObjectId()}}
	for _, f := range ids {
		if err := optionalID(f.dst, f.src); err != nil {
			return AuditRecord{}, err
		}
	}
	return rec, nil
}

// optionalID sets dst from a 16-byte id; empty leaves it zero, any other size is ErrProtocol.
func optionalID(dst *sync.ID, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	id, err := toID(b)
	*dst = id
	return err
}
