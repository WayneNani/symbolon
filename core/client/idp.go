package client

import (
	"context"

	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// IdP policy (spec/24, IdPService). The server's answers are hints and inputs to its own gate; the client's check
// relies on none of them (IP-17).

var _ sync.IdPTransport = (*Session)(nil)

// maxIdPList bounds the linked vaults and member logins of one GetOrgIdP answer.
const maxIdPList = 4096

// SessionPublicKey implements sync.IdPTransport: the public key of the current session (nil without one).
func (s *Session) SessionPublicKey() []byte {
	_, key := s.credentials()
	if key == nil {
		return nil
	}
	return key.Public().Bytes()
}

// GetOrgIdP implements sync.IdPTransport.
func (s *Session) GetOrgIdP(ctx context.Context, org sync.ID) (sync.IdPView, error) {
	r, err := unary(ctx, s, s.svc.idp.GetOrgIdP, &symbolonv1.GetOrgIdPRequest{OrgId: org[:]})
	if err != nil {
		return sync.IdPView{}, err
	}
	if len(r.GetLinkedVaultIds()) > maxIdPList {
		return sync.IdPView{}, ErrProtocol
	}
	if len(r.GetMembers()) > maxIdPList {
		return sync.IdPView{}, ErrProtocol
	}
	v := sync.IdPView{PolicySeq: r.GetPolicySeq(), SubjectBound: r.GetSubjectBound(), ValidUntil: unixOf(r.GetValidUntil())}
	if m := r.GetIdp(); m != nil {
		v.Policy = &logs.IdPPolicy{Issuer: m.GetIssuer(), ClientID: m.GetClientId(), MaxAge: uint64(m.GetMaxAge()),
			Group: m.GetGroup()}
	}
	for _, b := range r.GetLinkedVaultIds() {
		id, err := toID(b)
		if err != nil {
			return sync.IdPView{}, err
		}
		v.Vaults = append(v.Vaults, id)
	}
	for _, m := range r.GetMembers() {
		id, err := toID(m.GetAccountId())
		if err != nil {
			return sync.IdPView{}, err
		}
		v.Members = append(v.Members, sync.IdPMemberLogin{Account: id, ValidUntil: unixOf(m.GetValidUntil())})
	}
	return v, nil
}

// SetOrgIdP implements sync.IdPTransport.
func (s *Session) SetOrgIdP(ctx context.Context, org sync.ID, v logs.IdPPolicy, policySeq uint64) error {
	_, err := unary(ctx, s, s.svc.idp.SetOrgIdP, &symbolonv1.SetOrgIdPRequest{OrgId: org[:], PolicySeq: policySeq,
		Idp: &symbolonv1.OrgIdP{Issuer: v.Issuer, ClientId: v.ClientID, MaxAge: uint32(min(v.MaxAge, 1<<32-1)), //nolint:gosec // G115: capped
			Group: v.Group}})
	return err
}

// ClearOrgIdP implements sync.IdPTransport.
func (s *Session) ClearOrgIdP(ctx context.Context, org sync.ID) error {
	_, err := unary(ctx, s, s.svc.idp.ClearOrgIdP, &symbolonv1.ClearOrgIdPRequest{OrgId: org[:]})
	return err
}

// LinkVaultOrg implements sync.IdPTransport.
func (s *Session) LinkVaultOrg(ctx context.Context, vault, org sync.ID) error {
	_, err := unary(ctx, s, s.svc.idp.LinkVaultOrg, &symbolonv1.LinkVaultOrgRequest{VaultId: vault[:], OrgId: org[:]})
	return err
}

// PresentIdPAssertion implements sync.IdPTransport.
func (s *Session) PresentIdPAssertion(ctx context.Context, org sync.ID, idToken string) (uint64, error) {
	r, err := unary(ctx, s, s.svc.idp.PresentIdPAssertion, &symbolonv1.PresentIdPAssertionRequest{OrgId: org[:],
		IdToken: idToken})
	if err != nil {
		return 0, err
	}
	return unixOf(r.GetValidUntil()), nil
}

// ResetIdPSubject implements sync.IdPTransport.
func (s *Session) ResetIdPSubject(ctx context.Context, org, account sync.ID) error {
	_, err := unary(ctx, s, s.svc.idp.ResetIdPSubject, &symbolonv1.ResetIdPSubjectRequest{OrgId: org[:],
		AccountId: account[:]})
	return err
}

// unixOf returns a timestamp in Unix seconds, 0 when it is absent (nil-safe getter) or before 1970.
func unixOf(t *timestamppb.Timestamp) uint64 { return unix(t.GetSeconds()) }
