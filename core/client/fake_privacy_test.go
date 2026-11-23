package client_test

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// fakePrivacy serves PrivacyService over memserver and checks the deletion signature like server/ (spec/05 §15.1
// AD-1), independently of the client's code.
type fakePrivacy struct{ f *fake }

var _ symbolonv1connect.PrivacyServiceHandler = fakePrivacy{}

type deletionMsg struct {
	V         uint64 `cbor:"v"`
	Server    string `cbor:"server"`
	Account   []byte `cbor:"account"`
	Authority []byte `cbor:"authority"`
	Challenge []byte `cbor:"challenge"`
	Handle    string `cbor:"handle"`
}

func (p fakePrivacy) BeginAccountDeletion(ctx context.Context, req *connect.Request[symbolonv1.BeginAccountDeletionRequest]) (*connect.Response[symbolonv1.BeginAccountDeletionResponse], error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	m := p.f.mem.Session(s.account)
	res := &symbolonv1.BeginAccountDeletionResponse{}
	blockers := m.DeletionBlockers(ctx)
	for _, b := range blockers {
		kind := symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_VAULT
		if b.Org {
			kind = symbolonv1.DeletionBlockerKind_DELETION_BLOCKER_KIND_ORG
		}
		res.Blockers = append(res.Blockers, &symbolonv1.DeletionBlocker{Kind: kind, Id: append([]byte(nil), b.ID[:]...),
			Members: uint32(b.Members)}) //nolint:gosec // G115: small test counts
	}
	if len(blockers) > 0 {
		return connect.NewResponse(res), nil
	}
	cid, value := random(16), random(32)
	p.f.mu.Lock()
	p.f.challenges[string(cid)] = challenge{account: s.account, authority: id(req.Msg.GetAuthorityId()), value: value}
	p.f.mu.Unlock()
	res.ChallengeId, res.Challenge, res.ExpiresAt = cid, value, timestamppb.New(time.Now().Add(5*time.Minute))
	return connect.NewResponse(res), nil
}

func (p fakePrivacy) DeleteAccount(ctx context.Context, req *connect.Request[symbolonv1.DeleteAccountRequest]) (*connect.Response[symbolonv1.DeleteAccountResponse], error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	denied := connect.NewError(connect.CodePermissionDenied, errors.New("deletion request invalid"))
	p.f.mu.Lock()
	c, found := p.f.challenges[string(req.Msg.GetChallengeId())]
	delete(p.f.challenges, string(req.Msg.GetChallengeId()))
	a := p.f.authorities[[2]logs.ID{c.account, c.authority}]
	handle := ""
	for h, acct := range p.f.handles {
		if acct == s.account {
			handle = h
		}
	}
	p.f.mu.Unlock()
	if !found || c.account != s.account || a.bundle == nil {
		return nil, denied
	}
	msg, _ := cbor.Marshal(deletionMsg{V: 1, Server: p.f.origin, Account: c.account[:], Authority: c.authority[:],
		Challenge: c.value, Handle: handle})
	sig, err := crypto.ParseSignature(req.Msg.GetSignature())
	if err != nil {
		return nil, denied
	}
	if crypto.Verify(a.bundle, "account-delete", msg, sig) != nil {
		return nil, denied
	}
	if _, err := p.f.mem.Session(s.account).DeleteAccount(ctx, handle); err != nil {
		if errors.Is(err, memserver.ErrBlocked) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("blocked"))
		}
		return nil, codeOf(err)
	}
	p.f.mu.Lock()
	for k := range p.f.authorities {
		if k[0] == s.account {
			delete(p.f.authorities, k)
		}
	}
	for k, x := range p.f.sessions {
		if x.account == s.account {
			delete(p.f.sessions, k)
		}
	}
	delete(p.f.handles, handle)
	p.f.mu.Unlock()
	return connect.NewResponse(&symbolonv1.DeleteAccountResponse{}), nil
}

func (p fakePrivacy) ExportAccountData(ctx context.Context, _ *connect.Request[symbolonv1.ExportAccountDataRequest]) (*connect.Response[symbolonv1.ExportAccountDataResponse], error) {
	m, err := p.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	doc, _ := m.ExportServerData(ctx)
	return connect.NewResponse(&symbolonv1.ExportAccountDataResponse{Document: doc}), nil
}

var fakeAuditKinds = map[string]symbolonv1.AuditObjectKind{
	"item": symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_ITEM, "vault-envelope": symbolonv1.AuditObjectKind_AUDIT_OBJECT_KIND_VAULT_ENVELOPE,
}

func (p fakePrivacy) GetVaultAudit(ctx context.Context, req *connect.Request[symbolonv1.GetVaultAuditRequest]) (*connect.Response[symbolonv1.GetVaultAuditResponse], error) {
	m, err := p.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	size := min(int(req.Msg.GetPageSize()), p.f.pageSize())
	recs, more, err := m.VaultAudit(ctx, id(req.Msg.GetVaultId()), req.Msg.GetBeforeCursor(), size)
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.GetVaultAuditResponse{HasMore: more}
	for _, r := range recs {
		n := r.Number
		res.Records = append(res.Records, &symbolonv1.AuditRecord{Cursor: r.Cursor, At: timestamppb.New(time.Unix(int64(r.At), 0)), //nolint:gosec // G115: test clock
			AccountId: append([]byte(nil), r.Account[:]...), Kind: fakeAuditKinds[r.Kind], ObjectId: append([]byte(nil), r.Object[:]...),
			Number: &n})
	}
	return connect.NewResponse(res), nil
}
