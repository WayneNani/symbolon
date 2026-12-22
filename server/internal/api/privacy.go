package api

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// privacyServer implements PrivacyService (spec/05 §15): account deletion with a fresh authority signature, the
// export of the caller's server-side metadata and the access records of a vault for its admins. All of it is
// server-asserted; the server never sees content here either.
type privacyServer struct{ *server }

var (
	errDeletion = connect.NewError(connect.CodePermissionDenied, errors.New("deletion request invalid"))
	// errDeletionKind tells the honest user of a recovery or emergency authority what to do instead (AD-1).
	errDeletionKind = connect.NewError(connect.CodePermissionDenied,
		errors.New("only an active device or passkey of the account can delete it"))
	errBlocked = connect.NewError(connect.CodeFailedPrecondition,
		errors.New("the account is the only admin or owner of a shared vault or org; hand it over first"))
)

// deletionErr maps the refusals of a deletion: blockers, and challenges, authorities or accounts that do not exist or
// may not delete (without saying which).
func deletionErr(err error) error {
	switch {
	case errors.Is(err, store.ErrBlocked):
		return errBlocked
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrForbidden), errors.Is(err, store.ErrTooYoung):
		return errDeletion
	}
	return err
}

// mayDelete refuses an authority that may not delete the account, or not yet (AD-1), with a reason of its own: the
// caller is signed in to the account and sees its authorities anyway (ListAuthorities).
func (p privacyServer) mayDelete(ctx context.Context, id store.Identity, authority store.ID) error {
	from, err := p.st.DeletionAllowedFrom(ctx, id, authority)
	if errors.Is(err, store.ErrNotFound) {
		return errDeletionKind
	}
	if err != nil {
		return err
	}
	if !from.After(time.Now()) {
		return nil
	}
	return notYet(from)
}

// notYet is the refusal of an authority registered less than 7 days ago, with the time from which it may delete.
func notYet(from time.Time) error {
	ce := connect.NewError(connect.CodePermissionDenied, errors.New("this device or passkey was added less than 7 days "+
		"ago and cannot delete the account before "+from.UTC().Format("2006-01-02 15:04 MST")+
		"; use one that was added earlier"))
	if d, err := connect.NewErrorDetail(&symbolonv1.DeletionNotYet{AllowedFrom: ts(from)}); err == nil {
		ce.AddDetail(d)
	}
	return ce
}

var blockerKinds = map[string]symbolonv1.DeletionBlockerKind{
	"vault": symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_VAULT,
	"org":   symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_ORG,
}

func (p privacyServer) BeginAccountDeletion(ctx context.Context, req *connect.Request[symbolonv1.BeginAccountDeletionRequest]) (*connect.Response[symbolonv1.BeginAccountDeletionResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	blockers, err := p.st.DeletionBlockers(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.BeginAccountDeletionResponse{}
	for _, b := range blockers {
		res.Blockers = append(res.Blockers, &symbolonv1.DeletionBlocker{Kind: blockerKinds[b.Kind],
			Id: append([]byte(nil), b.ID[:]...), Members: uint32(min(b.Members, 1<<31))}) //nolint:gosec // G115: bounded
	}
	if len(blockers) > 0 {
		return connect.NewResponse(res), nil
	}
	authority := id16(req.Msg.GetAuthorityId())
	if err := p.mayDelete(ctx, id, authority); err != nil {
		return nil, toConnect(ctx, err)
	}
	c := store.Challenge{ID: newID(), Kind: "account-delete", Account: id.Account, AuthorityID: authority,
		Challenge: random(32)}
	expires, err := p.st.CreateChallenge(ctx, c, challengeTTL)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res.ChallengeId, res.Challenge, res.ExpiresAt = c.ID[:], c.Challenge, ts(expires)
	return connect.NewResponse(res), nil
}

func (p privacyServer) DeleteAccount(ctx context.Context, req *connect.Request[symbolonv1.DeleteAccountRequest]) (*connect.Response[symbolonv1.DeleteAccountResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	c, err := p.st.TakeChallenge(ctx, id16(req.Msg.GetChallengeId()), "account-delete")
	if err != nil {
		return nil, toConnect(ctx, deletionErr(err))
	}
	if c.Account != id.Account {
		return nil, errDeletion
	}
	_, stored, err := p.st.SigninAuthority(ctx, c.Account, c.AuthorityID)
	if err != nil {
		return nil, toConnect(ctx, deletionErr(err))
	}
	bundle, err := crypto.ParseBundle(stored)
	if err != nil {
		return nil, toConnect(ctx, err) // stored bundles were validated at registration
	}
	handle, err := p.st.AccountHandle(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	msg := auth.DeletionMessage(p.origin, c.Account[:], c.AuthorityID[:], c.Challenge, handle)
	if err := auth.VerifyDeletion(bundle, msg, req.Msg.GetSignature()); err != nil {
		return nil, errDeletion
	}
	// The database decides whether this authority may delete (AD-1); BeginAccountDeletion told the user the reason.
	if err := p.st.DeleteAccount(ctx, id, c.AuthorityID); err != nil {
		return nil, toConnect(ctx, deletionErr(err))
	}
	return connect.NewResponse(&symbolonv1.DeleteAccountResponse{}), nil
}

func (p privacyServer) ExportAccountData(ctx context.Context, _ *connect.Request[symbolonv1.ExportAccountDataRequest]) (*connect.Response[symbolonv1.ExportAccountDataResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	doc, err := p.st.ExportAccount(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ExportAccountDataResponse{Document: doc}), nil
}

var auditKinds = map[string]symbolonv1.AuditObjectKind{
	"item":             symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_ITEM,
	"vault-envelope":   symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_VAULT_ENVELOPE,
	"machine-envelope": symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_MACHINE_ENVELOPE,
	"attachment-chunk": symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_ATTACHMENT_CHUNK,
}

// optID returns the bytes of an id, or nil for the zero id.
func optID(b store.ID) []byte {
	if b == (store.ID{}) {
		return nil
	}
	return append([]byte(nil), b[:]...)
}

func (p privacyServer) GetVaultAudit(ctx context.Context, req *connect.Request[symbolonv1.GetVaultAuditRequest]) (*connect.Response[symbolonv1.GetVaultAuditResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	records, more, err := p.st.VaultAudit(ctx, id, id16(m.GetVaultId()), int64Of(m.GetBeforeCursor()), pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetVaultAuditResponse{HasMore: more}
	for _, r := range records {
		a := &symbolonv1.AuditRecord{Cursor: uint64Of(r.Cursor), At: ts(r.At), AccountId: optID(r.Account),
			AuthorityId: optID(r.Authority), MachineId: optID(r.Machine), Kind: auditKinds[r.Kind], ObjectId: optID(r.Object)}
		if r.Number != nil {
			n := uint64Of(*r.Number)
			a.Number = &n
		}
		res.Records = append(res.Records, a)
	}
	return connect.NewResponse(res), nil
}
