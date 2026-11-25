package sync

import (
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
)

// IdP logins of this holder (spec/24 IP-17, 07 §2 idp): the honest-client side of the org policy "IdP required".
// The server's gate (IP-14) is separate; this check binds honest clients whatever the server does.

// IdPTransport reaches the server's IdPService (spec/24 IP-9…IP-15; *client.Session and the memserver implement
// it). The server's answers are hints for the user and inputs to its own gate; the client's check (idpAllows)
// relies on none of them.
type IdPTransport interface {
	// SessionPublicKey returns the public key of the current server session; the nonce of a login binds it (IP-6).
	SessionPublicKey() []byte
	// GetOrgIdP returns the server's mirror of an org and this session's login state (a hint).
	GetOrgIdP(ctx context.Context, org ID) (IdPView, error)
	// SetOrgIdP sets the server's mirror after the set-policy at policySeq (IP-15).
	SetOrgIdP(ctx context.Context, org ID, v logs.IdPPolicy, policySeq uint64) error
	// ClearOrgIdP drops the server's mirror after the set-policy that removed idp (IP-15).
	ClearOrgIdP(ctx context.Context, org ID) error
	// LinkVaultOrg records at the server that an org-owned vault belongs to the org (IP-15).
	LinkVaultOrg(ctx context.Context, vault, org ID) error
	// PresentIdPAssertion presents an ID token for the org and returns until when (Unix seconds, the server's
	// clock) the login backs this device's sessions (IP-9…IP-11).
	PresentIdPAssertion(ctx context.Context, org ID, idToken string) (uint64, error)
	// ResetIdPSubject removes the subject binding of a member (IP-12).
	ResetIdPSubject(ctx context.Context, org, account ID) error
}

// IdPView is what the server reports about an org's IdP mirror (a hint, IP-16): the mirror (nil without one), the
// position of its set-policy, until when this session's login counts (0: none), whether a subject is bound, the
// linked vaults the caller is a member of and, for owners and admins, the members' latest login expiries.
type IdPView struct {
	Policy       *logs.IdPPolicy
	PolicySeq    uint64
	ValidUntil   uint64
	SubjectBound bool
	Vaults       []ID
	Members      []IdPMemberLogin
}

// IdPMemberLogin is a member's latest login expiry as the server reports it (IP-19).
type IdPMemberLogin struct {
	Account    ID
	ValidUntil uint64
}

// ErrIdPLogin: the org's policy requires a recent login at its IdP and this holder has none for the policy's
// issuer and client id, or it ran out (IP-17); or the server refused for the same reason (IP-14). The org's vaults
// are not used until `symbolon org idp login <org>` succeeds.
const ErrIdPLogin Error = "sync: the org requires a recent IdP login"

// IdPLogin is a login at an org's IdP that the server accepted (07 §2 idp): the issuer and client id it was made
// for, the holder's clock when the server accepted it and the subject binding of IP-12.
type IdPLogin struct {
	Org      ID     `cbor:"org"`
	Issuer   string `cbor:"issuer"`
	ClientID string `cbor:"client_id"`
	At       uint64 `cbor:"at"`
	Subject  Hash   `cbor:"subject"`
}

func idpKey(l IdPLogin) []byte { return l.Org[:] }

// RecordIdPLogin records a login for org on the holder's clock (IP-17), replacing an earlier one. It reports
// whether an earlier login for the same issuer had another subject (the client warns, IP-17).
func (e *Engine) RecordIdPLogin(ctx context.Context, org ID, issuer, clientID string, subject Hash) (bool, error) {
	changed := false
	err := e.run(ctx, func(w *ClientState) error {
		l := IdPLogin{Org: org, Issuer: issuer, ClientID: clientID, At: e.cfg.Now(), Subject: subject}
		i, found := slices.BinarySearchFunc(w.IdP, org, func(x IdPLogin, o ID) int { return compareIDs(x.Org, o) })
		if found {
			if w.IdP[i].Issuer == issuer {
				changed = w.IdP[i].Subject != subject
			}
			w.IdP[i] = l
			return nil
		}
		w.IdP = slices.Insert(w.IdP, i, l)
		return nil
	})
	return changed, err
}

// IdPLoginOf returns the recorded login for org, if any.
func (e *Engine) IdPLoginOf(org ID) (IdPLogin, bool) {
	i, found := slices.BinarySearchFunc(e.st.IdP, org, func(x IdPLogin, o ID) int { return compareIDs(x.Org, o) })
	if !found {
		return IdPLogin{}, false
	}
	return e.st.IdP[i], true
}

// IdPValidUntil returns until when (holder clock) the recorded login for org satisfies the policy value v, and
// whether it does now (IP-17): same issuer and client id, at ≤ now < at + max_age.
func (e *Engine) IdPValidUntil(org ID, v *logs.IdPPolicy) (uint64, bool) {
	l, _ := e.IdPLoginOf(org) // without a login: the zero login, whose empty issuer never matches a policy (IP-4)
	if l.Issuer != v.Issuer {
		return 0, false
	}
	if l.ClientID != v.ClientID {
		return 0, false
	}
	until := l.At + v.MaxAge
	now := e.cfg.Now()
	if now < l.At {
		return until, false // the clock went back: no login from the future counts
	}
	return until, now < until
}

// idpAllows checks the policy key idp for org (IP-17). Machines are exempt: they have no IdP account and no human
// (IP-14); their access is their grant.
func (e *Engine) idpAllows(org ID, v *logs.IdPPolicy) error {
	if v == nil {
		return nil
	}
	if e.st.Joined == JoinedMachine {
		return nil
	}
	if _, ok := e.IdPValidUntil(org, v); !ok {
		return ErrIdPLogin
	}
	return nil
}
