package sync

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Contacts and orgs (02 §12, 03 §6, 05 §8, 07 §2): pins of other accounts and orgs, org logs, invitations.

// pinRank orders pin states: verified > tofu > seen.
func pinRank(state string) int {
	switch state {
	case PinVerified:
		return 2
	case PinTOFU:
		return 1
	default:
		return 0
	}
}

// accepted reports whether the user accepted a pin (tofu or verified, PN-1), as OL-4 requires of the accounts that
// establish an org membership. Accounts merely seen while validating signatures are not accepted.
func accepted(p Pin) bool { return pinRank(p.State) > 0 }

// ownGenesis returns the genesis kid of the own account.
func (e *Engine) ownGenesis() crypto.Kid { return e.cfg.Account.Log().GenesisKid() }

// ownAccount returns the own account id.
func (e *Engine) ownAccount() ID { return e.cfg.Account.Log().Account() }

// Contact fetches and validates another account's log from its pin (PN-1, PN-3) and makes it a contact: a new or
// merely seen account becomes "tofu", a verified pin stays verified. A served genesis kid that differs from the pin
// is crypto.ErrKeyChanged; the own account is ErrInvalid. The server lets a client read only accounts that share a
// vault or an org with it (05 §8).
func (e *Engine) Contact(ctx context.Context, account ID) (Pin, error) {
	var pin Pin
	err := e.run(ctx, func(w *ClientState) error {
		p, err := e.contact(w, account)
		pin = p
		return err
	})
	return pin, err
}

func (e *Engine) contact(w *ClientState, account ID) (Pin, error) {
	if account == e.ownAccount() {
		return Pin{}, ErrInvalid
	}
	if _, err := e.peer(account); err != nil {
		return Pin{}, err
	}
	pin, _ := lookup(w.Peers, account[:], pinKey)
	if !accepted(pin) {
		pin.State = PinTOFU
	}
	w.Peers = upsert(w.Peers, pin, pinKey)
	return pin, nil
}

// Pin returns the pin of another account, if any.
func (e *Engine) Pin(account ID) (Pin, bool) { return lookup(e.st.Peers, account[:], pinKey) }

// SafetyNumber returns the safety number of the own account and a pinned account (01 §11, A11); an account that
// is not pinned is ErrNotFound.
func (e *Engine) SafetyNumber(account ID) (string, error) {
	p, ok := e.Pin(account)
	if !ok {
		return "", ErrNotFound
	}
	return crypto.SafetyNumber(e.ownGenesis(), p.Account.Genesis), nil
}

// matchSafety compares a typed safety number with the one of two genesis kids, ignoring whitespace (ErrMismatch).
func matchSafety(typed string, a, b crypto.Kid) error {
	want := strings.Join(strings.Fields(crypto.SafetyNumber(a, b)), "")
	if strings.Join(strings.Fields(typed), "") != want {
		return ErrMismatch
	}
	return nil
}

// VerifyContact marks a pinned account verified after the user compared the safety number with the contact
// (PN-1): typed must equal SafetyNumber (whitespace ignored), otherwise ErrMismatch. An account that is not pinned
// is ErrNotFound.
func (e *Engine) VerifyContact(ctx context.Context, account ID, typed string) error {
	return e.run(ctx, func(w *ClientState) error {
		p, ok := lookup(w.Peers, account[:], pinKey)
		if !ok {
			return ErrNotFound
		}
		if err := matchSafety(typed, e.ownGenesis(), p.Account.Genesis); err != nil {
			return err
		}
		now := e.now()
		p.State, p.Verified = PinVerified, &now
		w.Peers = upsert(w.Peers, p, pinKey)
		return nil
	})
}

// servedLog fetches another account's log from genesis and validates it without any pin.
func (e *Engine) servedLog(ctx context.Context, account ID) (*logs.AccountLog, error) {
	if account == e.ownAccount() {
		return nil, ErrInvalid
	}
	served, err := e.fetchLog(ctx, accountLog(account), 0)
	if err != nil {
		return nil, err
	}
	l, err := logs.ReplayAccount(account, served)
	if err != nil {
		return nil, err
	}
	if l.Len() == 0 {
		return nil, ErrNotFound
	}
	return l, nil
}

// ServedSafetyNumber validates the log the server serves for an account from its genesis, without the pin check,
// and returns the safety number of its genesis kid. After crypto.ErrKeyChanged (PN-3) the user compares it with the
// contact before AcceptKeyChange; sharing with the account stays blocked until then.
func (e *Engine) ServedSafetyNumber(ctx context.Context, account ID) (string, error) {
	l, err := e.servedLog(ctx, account)
	if err != nil {
		return "", err
	}
	return crypto.SafetyNumber(e.ownGenesis(), l.GenesisKid()), nil
}

// AcceptKeyChange re-pins an account whose served genesis kid differs from its pin (PN-3), after the user compared
// the safety number of the served genesis kid with the contact: typed must match it (ErrMismatch). The new pin is
// verified and the served log replaces the old copy. It is also the explicit re-pin of 03 FR-12 for a fork that the
// copy cannot compare (ErrNoCopy): the served log is taken from genesis without comparing it with the pinned branch.
func (e *Engine) AcceptKeyChange(ctx context.Context, account ID, typed string) error {
	return e.run(ctx, func(w *ClientState) error {
		l, err := e.servedLog(ctx, account)
		if err != nil {
			return err
		}
		if err := matchSafety(typed, e.ownGenesis(), l.GenesisKid()); err != nil {
			return err
		}
		now := e.now()
		w.Peers = upsert(w.Peers, Pin{Account: l.Ref(), State: PinVerified, Since: now, Verified: &now, Seen: l.Head()}, pinKey)
		setCopy(w, accountLog(account), l.Entries())
		e.peers[account] = &LogReplica{l: l}
		return nil
	})
}

// ---- Orgs ----

func orgLog(id ID) logs.LogID { return logs.LogID{Kind: logs.KindOrg, ID: id} }

// ErrInvited: the own account is only invited to an org whose log this device already knows further (05 SH-3): it joined
// again after its removal and waits for its admission. That is the server's word (invited), so the org is not used, and
// mark and copy stay.
const ErrInvited Error = "sync: the server says that this account is only invited to the org and waits for its admission"

// errNoOrgLog reports a pinned org whose log the server does not serve.
var errNoOrgLog = fmt.Errorf("%w: the server serves no log for a pinned org", ErrRollback)

// Org returns the validated copy of an org log from the last operation, if any.
func (e *Engine) Org(org ID) (*logs.OrgLog, bool) {
	o, ok := e.orgs[org]
	return o, ok
}

// OrgPin returns the pin of an org, if any.
func (e *Engine) OrgPin(org ID) (OrgPin, bool) { return lookup(e.st.Orgs, org[:], orgKey) }

// SyncOrg fetches and validates the log of a pinned org (FR-2 against its high-water mark, FR-6, LV, OL, SR-2).
// Only pinned orgs are used (PN-4): an org that is not pinned is logs.ErrUnauthorised, so the server cannot add the
// user to an org of its own making (BW08); a served genesis that differs from the pinned OrgRef is
// crypto.ErrKeyChanged (BW09); a log the server withholds is ErrRollback, one it withholds from an account that is only
// invited ErrInvited.
func (e *Engine) SyncOrg(ctx context.Context, org ID) (*logs.OrgLog, error) {
	var out *logs.OrgLog
	err := e.run(ctx, func(w *ClientState) error {
		o, err := e.syncOrg(ctx, w, org)
		out = o
		return err
	})
	return out, err
}

func (e *Engine) syncOrg(ctx context.Context, w *ClientState, org ID) (*logs.OrgLog, error) {
	pin, ok := lookup(w.Orgs, org[:], orgKey)
	if !ok {
		return nil, fmt.Errorf("%w: org %s is not pinned (PN-4)", logs.ErrUnauthorised, org)
	}
	e.call.orgs[org] = true
	o, err := e.advanceOrg(ctx, w, org, pin)
	if err = e.invited(ctx, pin.Org, err); !stopped(err) { // before FR-9, which would shorten the copy
		return o, err
	}
	dropped, derr := e.dropOwn(ctx, w, orgLog(org)) // FR-9, as in syncVaultLog
	if derr != nil {
		return nil, derr
	}
	if !dropped {
		return nil, err
	}
	return e.advanceOrg(ctx, w, org, pin)
}

// invited returns ErrInvited for the rollback of an org log if the server explains it: it serves the genesis of the pin
// alone, as to every invited account (05 SH-2), and lists the own account as invited. The claim changes what the user is
// told and nothing else: every other error, also with a list or log that cannot be fetched, is returned as it is.
func (e *Engine) invited(ctx context.Context, org logs.OrgRef, err error) error {
	if !errors.Is(err, ErrRollback) {
		return err
	}
	served, _ := e.fetchLog(ctx, orgLog(org.Org), 0)
	if len(served) != 1 || served[0].Hash() != org.Genesis {
		return err
	}
	orgs, _ := e.cfg.Transport.ListOrgs(ctx)
	if !slices.Contains(orgs, Membership{ID: org.Org, Role: MirrorInvited}) {
		return err
	}
	return ErrInvited
}

// advanceOrg advances an org log against its high-water mark (see syncVaultLog).
func (e *Engine) advanceOrg(ctx context.Context, w *ClientState, org ID, pin OrgPin) (*logs.OrgLog, error) {
	cur, ok := e.orgs[org]
	if !ok {
		cur = logs.NewOrgLog(org, resolver{e})
	}
	hwm, _ := lookup(w.Logs.Orgs, org[:], hwmKey)
	served, err := e.fetchLog(ctx, orgLog(org), from(cur.Len()))
	if err != nil {
		return nil, refusal{err: err, log: orgLog(org)}
	}
	if err := orgGenesis(served, pin.Org.Genesis); err != nil {
		return nil, err
	}
	cand := cur
	if short(cur.Len(), hwm.HWM) {
		have := cur.Entries()
		cand, err = logs.ReplayOrg(org, resolver{e}, have) // a replay, not a Clone, and its error (see advanceVaultLog)
		if err := anchorPendingOnly(cand, have, err); err != nil {
			return nil, err
		}
	}
	if err := e.recheck(ctx, w, func() error { return cand.Sync(served) }); err != nil {
		return nil, err
	}
	if err := contains(cand, hwm.HWM); err != nil {
		return nil, err
	}
	if cand.Len() == 0 {
		return nil, errNoOrgLog
	}
	// The genesis was compared with the pin when it was served (orgGenesis); pins never change.
	e.orgs[org] = cand
	last, _ := cand.Entry(cand.Len() - 1)
	w.Logs.Orgs = upsert(w.Logs.Orgs, LogHWM{ID: org, HWM: last.Ref()}, hwmKey)
	setCopy(w, orgLog(org), cand.Entries()) // together with the mark (07 CS-16)
	return cand, nil
}

// orgGenesis compares a served genesis entry with the pinned OrgRef before the log is compared with the copy:
// another genesis is crypto.ErrKeyChanged (PN-4, BW09), not only a fork.
func orgGenesis(served []*logs.Entry, pinned Hash) error {
	if len(served) == 0 {
		return nil
	}
	if served[0].Seq != 0 {
		return nil
	}
	if served[0].Hash() != pinned {
		return crypto.ErrKeyChanged
	}
	return nil
}

// org resolves an org for vault-log replay (logs.Resolver, VL-1, VL-3, VL-7): inside an operation the pinned org
// log is synced once; the copy must have the genesis named by ref.
func (e *Engine) org(ref logs.OrgRef) (*logs.OrgLog, error) {
	if err := e.syncOrgOnce(ref.Org); err != nil {
		return nil, err
	}
	o, ok := e.orgs[ref.Org]
	if !ok {
		return nil, ErrNotFound
	}
	if o.Ref().Genesis != ref.Genesis {
		return nil, crypto.ErrKeyChanged
	}
	return o, nil
}

// syncOrgOnce syncs an org log the first time an operation needs it.
func (e *Engine) syncOrgOnce(org ID) error {
	c := e.call
	if c == nil {
		return nil
	}
	if c.orgs[org] {
		return nil
	}
	_, err := e.syncOrg(c.ctx, c.w, org)
	return err
}

// PinOrg pins an org by an OrgRef that the own account recorded in its personal vault (07 §2: org pins are kept
// there for durability), on a holder that joined without a handover (recovery code with CF-5, emergency secret, 12)
// and therefore holds no org pins. The pin is "tofu"; an org pinned already keeps its pin, and another genesis for
// it is crypto.ErrKeyChanged. Nothing is fetched: SyncOrg validates the served log against the pin (PN-4).
func (e *Engine) PinOrg(ctx context.Context, ref logs.OrgRef) error {
	return e.run(ctx, func(w *ClientState) error { return e.pinOrg(w, ref, PinTOFU) })
}

// pinOrg pins an org by its OrgRef (PN-4); a different genesis for an already pinned org is crypto.ErrKeyChanged.
func (e *Engine) pinOrg(w *ClientState, ref logs.OrgRef, state string) error {
	if old, ok := lookup(w.Orgs, ref.Org[:], orgKey); ok {
		if old.Org.Genesis != ref.Genesis {
			return crypto.ErrKeyChanged
		}
		return nil
	}
	w.Orgs = upsert(w.Orgs, OrgPin{Org: ref, State: state, Since: e.now()}, orgKey)
	return nil
}

// nextEntry builds the next entry of a log copy (seq, prev) of type typ, signed by identity, with the own signer
// element at the account-log head (SR-2) and, for org-owned vaults, org_ref.
func (e *Engine) nextEntry(c chainCopy, typ string, body any, orgRef *LogRef, identity *crypto.AuthorityKeys) *logs.Entry {
	d, _ := e.draft(c, typ, body, orgRef)
	return must(logs.NewEntry(d)).Sign(identity)
}

// ProposalTTL is the expiry of the quorum proposals this client creates, in seconds after creation (QU-4).
const ProposalTTL = 7 * 24 * 3600

// nextQuorum builds the next entry of an org-log copy in the quorum format (OL-6, QU-1): a fresh proposal id, the
// expiry ProposalTTL from now, and the quorum signature of identity over the proposal and the own signer element.
// With threshold 1 (phase 2) one owner or admin completes the quorum alone; the client shows the decoded change
// before it signs (QU-4).
func (e *Engine) nextQuorum(c chainCopy, typ string, body any, identity *crypto.AuthorityKeys) *logs.Entry {
	d, s := e.draft(c, typ, body, nil)
	d.Proposal = &logs.ProposalRef{ID: logs.NewID(), Expiry: e.now() + ProposalTTL}
	return logs.SignQuorum(must(logs.NewEntry(d)), identity, s)
}

// draft returns the draft of the next entry of a log copy with the own signer element at the account-log head
// (SR-2), and that element.
func (e *Engine) draft(c chainCopy, typ string, body any, orgRef *LogRef) (logs.Draft, logs.Signer) {
	l := e.cfg.Account.Log()
	s := logs.Signer{Account: l.Account(), Ref: l.Head()}
	d := logs.Draft{Log: c.ID(), Seq: c.Len(), Time: e.now(), Type: typ, Body: body, OrgRef: orgRef,
		Signers: []logs.Signer{s}}
	if c.Len() > 0 {
		last, _ := c.Entry(c.Len() - 1)
		h := last.Hash()
		d.Prev = &h
	}
	return d, s
}

// chainCopy is a validated log copy that new entries extend.
type chainCopy interface {
	ID() logs.LogID
	Len() uint64
	Entry(seq uint64) (*logs.Entry, bool)
}

// CreateOrg creates an org owned by the own account (OL-1, 05 §8 "family as an organisation"): the server registers
// the id, the genesis {org, owner, threshold: 1} is signed by the device's identity, and the org is pinned verified
// (PN-4).
func (e *Engine) CreateOrg(ctx context.Context, d *account.Device) (logs.OrgRef, error) {
	var ref logs.OrgRef
	err := e.run(ctx, func(w *ClientState) error {
		identity, err := writerOf(d)
		if err != nil {
			return err
		}
		org := logs.NewID()
		g := e.nextEntry(logs.NewOrgLog(org, resolver{e}), logs.TypeGenesis,
			logs.OrgGenesisBody{Org: org, Owner: e.cfg.Account.Log().Ref(), Threshold: 1}, nil, identity)
		scratch := logs.NewOrgLog(org, resolver{e})
		if err := scratch.Append(g); err != nil {
			return err
		}
		if err := e.cfg.Transport.CreateOrg(ctx, org); err != nil {
			return err
		}
		ref = scratch.Ref()
		w.Orgs = upsert(w.Orgs, OrgPin{Org: ref, State: PinVerified, Since: e.now()}, orgKey)
		return e.uploadOrg(ctx, w, g)
	})
	return ref, err
}

// uploadOrg appends a validated entry without follow-ups to an org log and syncs it: it must hold the entry then (SY-9).
func (e *Engine) uploadOrg(ctx context.Context, w *ClientState, en *logs.Entry) error {
	entries := []*logs.Entry{en}
	return e.send(ctx, nil, nil, entries, nil, func() error { return e.syncedOrg(ctx, w, entries) })
}

// MirrorManager is the server-side org role of a member that manages a group (OL-3, SH-1): it may append to the
// org log (a set-group with unchanged managers) but not change the mirror.
const MirrorManager = "manager"

// MirrorInvited is the server-side role of an account that redeemed an invitation and is not admitted yet (SH-2).
const MirrorInvited = "invited"

// mirrorRole returns the server-side role that the access mirror should hold for an account after the usable head
// of an org log (SH-1): its org role, "manager" for a member that manages a group, "" for a non-member.
func mirrorRole(o *logs.OrgLog, account ID) string {
	r, _ := o.RoleAt(account, o.Head()) // the head is usable
	if r != logs.OrgMember {
		return string(r)
	}
	for _, g := range o.Groups() {
		if slices.Contains(g.Managers, account) {
			return MirrorManager
		}
	}
	return string(r)
}

// orgChange is one org-log entry to append: type, body, whether it uses the quorum format (OL-6), and the accounts
// whose server-side role it may change.
type orgChange struct {
	typ      string
	body     any
	quorum   bool
	accounts []ID
}

// orgEntry builds the next entry of an org-log copy for a change, in the quorum format if it needs one.
func (e *Engine) orgEntry(o *logs.OrgLog, c orgChange, identity *crypto.AuthorityKeys) *logs.Entry {
	if c.quorum {
		return e.nextQuorum(o, c.typ, c.body, identity)
	}
	return e.nextEntry(o, c.typ, c.body, nil, identity)
}

// orgOp makes one org-log change signed by the device's identity on top of the synced org log. A quorum change
// above threshold 1 becomes a relay proposal with the own approval (13 QR-3); every other change is appended at once
// after validating it on a scratch copy (LV, OL-1…OL-7, QU-1…QU-3, appendOrg). change builds the change from the
// synced copy. shown is empty or the head of the log that the user saw: with another head nothing is signed (ErrStale), so that
// the change of another admin is not replaced unseen (03 QU-4a, 13 QR-3).
func (e *Engine) orgOp(ctx context.Context, w *ClientState, org ID, d *account.Device,
	change func(o *logs.OrgLog) orgChange, shown ...LogRef) (QuorumOutcome, error) {
	identity, err := writerOf(d)
	if err != nil {
		return QuorumOutcome{}, err
	}
	o, err := e.syncOrg(ctx, w, org)
	if err != nil {
		return QuorumOutcome{}, err
	}
	if len(shown) > 0 && shown[0] != o.Head() {
		return QuorumOutcome{}, ErrStale
	}
	c := change(o)
	if c.quorum {
		if o.Threshold() > 1 {
			return e.propose(ctx, o, c, identity) // writerOf checked what quorumIdentity checks (13 QR-5)
		}
	}
	en := e.orgEntry(o, c, identity)
	return QuorumOutcome{Appended: true, Approvals: 1, Threshold: o.Threshold()}, e.appendOrg(ctx, w, o, en, c.accounts)
}

// appendOrg appends a new entry of an org log after validating it on a scratch copy, and syncs the log. The mirror
// roles of accounts that differ after the entry are follow-ups (SH-1, SH-9): staged before the upload, performed
// after it, also when the log then waits for the anchor of another account (send): the entry is stored, and a removed
// member would otherwise keep its server-side role until that anchor.
func (e *Engine) appendOrg(ctx context.Context, w *ClientState, o *logs.OrgLog, en *logs.Entry, accounts []ID) error {
	org := o.ID().ID
	scratch, err := logs.ReplayOrg(org, resolver{e}, o.Entries())
	if err := anchorPendingOnly(scratch, o.Entries(), err); err != nil {
		return err // the entries were validated before, but a log they name could not be fetched
	}
	if err := scratch.Append(en); err != nil {
		return err
	}
	var fs []Followup
	for _, a := range accounts {
		if r := mirrorRole(scratch, a); r != mirrorRole(o, a) {
			fs = append(fs, Followup{Log: orgLog(org), Entry: en.Ref(), Kind: FollowOrgMember, Target: a, Role: r})
		}
	}
	entries := []*logs.Entry{en}
	return e.send(ctx, nil, nil, entries, fs, func() error { return e.syncedOrg(ctx, w, entries) })
}

// Invitation is what an org admin hands to an invitee out of band (05 §8): the OrgRef, which the invitee pins
// (PN-4) and through whose genesis it learns the org owner, and the secret that redeems the server-side
// membership.
type Invitation struct {
	Org    logs.OrgRef
	Secret [16]byte
}

// invitationPrefix starts the text form of an invitation.
const invitationPrefix = "symbolon-org:"

var invitationEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// String returns the text form: "symbolon-org:" and the unpadded base32 of org id ‖ genesis hash ‖ secret.
func (i Invitation) String() string {
	b := slices.Concat(i.Org.Org[:], i.Org.Genesis[:], i.Secret[:])
	return invitationPrefix + strings.ToLower(invitationEncoding.EncodeToString(b))
}

// ParseInvitation parses the text form of an invitation (case-insensitive, surrounding whitespace ignored).
// Anything else is ErrInvalid.
func ParseInvitation(s string) (Invitation, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), invitationPrefix)
	if !ok {
		return Invitation{}, ErrInvalid
	}
	b, err := invitationEncoding.DecodeString(strings.ToUpper(rest))
	if err != nil {
		return Invitation{}, ErrInvalid
	}
	if len(b) != logs.IDSize+logs.HashSize+16 {
		return Invitation{}, ErrInvalid
	}
	var i Invitation
	copy(i.Org.Org[:], b)
	copy(i.Org.Genesis[:], b[logs.IDSize:])
	copy(i.Secret[:], b[logs.IDSize+logs.HashSize:])
	return i, nil
}

// InviteHash is the form in which the server stores an invitation secret: H(LABEL("org-invite") ‖ secret).
func InviteHash(secret []byte) Hash { return crypto.Hash(crypto.Label("org-invite"), secret) }

// Invite creates an invitation to a pinned org (05 §8): a fresh secret, whose hash the server stores (org owners and
// admins only), and the pinned OrgRef. An org that is not pinned is logs.ErrUnauthorised.
func (e *Engine) Invite(ctx context.Context, org ID) (Invitation, error) {
	pin, ok := e.OrgPin(org)
	if !ok {
		return Invitation{}, logs.ErrUnauthorised
	}
	inv := Invitation{Org: pin.Org}
	_, _ = rand.Read(inv.Secret[:]) // crypto/rand.Read never returns an error (Go ≥ 1.24)
	if err := e.cfg.Transport.CreateOrgInvite(ctx, org, logs.NewID(), InviteHash(inv.Secret[:])); err != nil {
		return Invitation{}, err
	}
	return inv, nil
}

// JoinOrg joins an org with an invitation: it pins the OrgRef that came out of band (PN-4; a different pin for the
// same org is crypto.ErrKeyChanged), redeems the invitation at the server, syncs the org log and makes the owner
// named by the pinned genesis a contact (tofu). An admin then admits the account (AddMember). On a device that knows the
// org's log from an earlier membership, log and contacts stay as they are until then (ErrInvited). An invitation that this
// account redeemed before joins again: the answer to the first try may have been lost. So a failed redemption counts only
// if the server does not serve the log.
func (e *Engine) JoinOrg(ctx context.Context, inv Invitation) error {
	return e.run(ctx, func(w *ClientState) error {
		if err := e.pinOrg(w, inv.Org, PinTOFU); err != nil {
			return err
		}
		redeemed := e.cfg.Transport.RedeemOrgInvite(ctx, inv.Org.Org, inv.Secret[:])
		o, err := e.syncOrg(ctx, w, inv.Org.Org)
		if errors.Is(err, ErrInvited) {
			return nil
		}
		if err != nil {
			return cmp.Or(redeemed, err)
		}
		_, err = e.contact(w, o.Owner().Account)
		return err
	})
}

// Waiting returns the applicants of an org (Applicants) after asking the server for its invitations. An admin compares
// their safety numbers before AddMember. The org log must have been synced (ErrNotFound otherwise).
func (e *Engine) Waiting(ctx context.Context, org ID) ([]ID, error) {
	o, ok := e.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	invs, err := e.cfg.Transport.ListOrgInvites(ctx, org)
	if err != nil {
		return nil, err
	}
	return Applicants(o, invs), nil
}

// Applicants returns the accounts that redeemed an invitation (a server hint) and are no members of the validated log, in the
// server's order, without duplicates.
func Applicants(o *logs.OrgLog, invs []OrgInvite) []ID {
	var out []ID
	for _, inv := range invs {
		id := inv.RedeemedBy
		if id == (ID{}) || member(o, id) || slices.Contains(out, id) {
			continue
		}
		out = append(out, id)
	}
	return out
}

// member reports whether account is a member of the org at its head.
func member(o *logs.OrgLog, account ID) bool {
	m, ok := o.Member(account)
	if !ok {
		return false
	}
	return m.RoleAt(o.Head().Seq) != logs.OrgNone
}

// AddMember admits an account to an org as a member (add-member, OL-3): the account becomes a contact (tofu, PN-1)
// and the entry is signed by the identity of the own account, which must be an owner or admin of the org. The
// account's server-side role moves from "invited" to "member" (SH-2, a follow-up).
func (e *Engine) AddMember(ctx context.Context, d *account.Device, org, member ID) error {
	return e.run(ctx, func(w *ClientState) error {
		pin, err := e.contact(w, member)
		if err != nil {
			return err
		}
		_, err = e.orgOp(ctx, w, org, d, func(*logs.OrgLog) orgChange {
			return orgChange{typ: logs.TypeAddMember, body: logs.AddMemberBody{Member: pin.Account, Role: logs.OrgMember},
				accounts: []ID{member}}
		})
		return err
	})
}

// RemoveMember removes a member from an org (remove-member, OL-2; in the quorum format if the member is an owner or
// admin, OL-6) and drops its server-side membership (a follow-up). Above threshold 1 the removal of an owner or admin
// becomes a relay proposal (13 QR-3; the outcome names it). Removing a member does not revoke its vault grants
// (OL-5): vault admins revoke them.
func (e *Engine) RemoveMember(ctx context.Context, d *account.Device, org, member ID) (QuorumOutcome, error) {
	return e.orgChange(ctx, d, org, func(o *logs.OrgLog) orgChange {
		r, _ := o.RoleAt(member, o.Head()) // the head is usable
		return orgChange{typ: logs.TypeRemoveMember, body: logs.RemoveMemberBody{Member: member},
			quorum: r.Admin(), accounts: []ID{member}}
	})
}

// SetOrgRole changes the org role of a member (set-role, OL-2, always in the quorum format, OL-6): owner, admin or
// member. The member's server-side role follows (a follow-up): owners and admins may append to the org log and
// change the mirror. Above threshold 1 the change becomes a relay proposal (13 QR-3). shown is as in orgOp.
func (e *Engine) SetOrgRole(ctx context.Context, d *account.Device, org, member ID, role logs.OrgRole, shown ...LogRef) (QuorumOutcome, error) {
	return e.orgChange(ctx, d, org, func(*logs.OrgLog) orgChange {
		return orgChange{typ: logs.TypeSetRole, body: logs.OrgSetRoleBody{Member: member, Role: role}, quorum: true,
			accounts: []ID{member}}
	}, shown...)
}

// orgChange runs orgOp as one operation.
func (e *Engine) orgChange(ctx context.Context, d *account.Device, org ID,
	change func(o *logs.OrgLog) orgChange, shown ...LogRef) (QuorumOutcome, error) {
	var out QuorumOutcome
	err := e.run(ctx, func(w *ClientState) error {
		q, err := e.orgOp(ctx, w, org, d, change, shown...)
		out = q
		return err
	})
	return out, err
}

// SetGroup sets the members and managers of a group of an org (set-group, OL-3). The lists are sorted here; they
// must be current members. An owner or admin may set any group; a manager of an existing group may change its
// members if managers is unchanged. Members that become or stop being managers get their server-side role
// "manager" or "member" (follow-ups; managers may append to the org log). shown is as in orgOp.
func (e *Engine) SetGroup(ctx context.Context, d *account.Device, org, group ID, members, managers []ID, shown ...LogRef) error {
	body := logs.SetGroupBody{Group: group, Members: sortedIDs(members), Managers: sortedIDs(managers)}
	_, err := e.orgChange(ctx, d, org, func(o *logs.OrgLog) orgChange { return groupChange(o, body) }, shown...)
	return err
}

// groupChange returns the set-group change of body with its follow-ups: the managers before and after it.
func groupChange(o *logs.OrgLog, body logs.SetGroupBody) orgChange {
	affected := body.Managers
	if g, ok := o.Group(body.Group); ok {
		affected = sortedIDs(append(slices.Clone(g.Managers), body.Managers...))
	}
	return orgChange{typ: logs.TypeSetGroup, body: body, accounts: affected}
}

// sortedIDs returns a sorted copy without duplicates (never nil, so that the CBOR list is present).
func sortedIDs(ids []ID) []ID {
	out := append([]ID{}, ids...)
	slices.SortFunc(out, compareIDs)
	return slices.Compact(out)
}

func compareIDs(a, b ID) int { return strings.Compare(string(a[:]), string(b[:])) }

// AnchorOrg appends an anchor to an org log after the own account rotated (AN-2), unless entries signed with one of
// the account's superseded identities appeared after the position validated before the rotation (the org
// high-water mark) and none with the current one after them: those may be forgeries by the removed authority and are reported (logs.ErrStaleIdentity).
func (e *Engine) AnchorOrg(ctx context.Context, d *account.Device, org ID) error {
	return e.run(ctx, func(w *ClientState) error {
		var scratch *logs.OrgLog
		identity, err := signer(d, func() (err error) { scratch, err = e.servedOrg(ctx, w, org); return err })
		if err != nil {
			return err
		}
		en := e.nextEntry(scratch, logs.TypeAnchor, logs.AnchorBody{}, nil, identity)
		if err := scratch.Append(en); err != nil {
			return err
		}
		return e.uploadOrg(ctx, w, en)
	})
}

// servedOrg fetches a pinned org log from its genesis and replays it for an anchor that may follow objects waiting
// for one (AnchorOrg, ReleaseOrg): the genesis of the pin (PN-4), no entry signed with a superseded identity of the
// own account after the high-water mark that waits for its anchor (AN-2, logs.ErrStaleIdentity), every served entry valid (a pending anchor is
// the log's own state), the mark contained (rollback, fork) and at least the genesis.
func (e *Engine) servedOrg(ctx context.Context, w *ClientState, org ID) (*logs.OrgLog, error) {
	pin, ok := lookup(w.Orgs, org[:], orgKey)
	if !ok {
		return nil, fmt.Errorf("%w: org %s is not pinned (PN-4)", logs.ErrUnauthorised, org)
	}
	hwm, _ := lookup(w.Logs.Orgs, org[:], hwmKey)
	served, err := e.fetchLog(ctx, orgLog(org), 0)
	if err != nil {
		return nil, err
	}
	if err := orgGenesis(served, pin.Org.Genesis); err != nil {
		return nil, err
	}
	var scratch *logs.OrgLog
	if err := e.recheck(ctx, w, func() (err error) { // as in servedVault
		if err := e.staleSince(served, hwm.HWM.Seq); err != nil {
			return err
		}
		scratch, err = logs.ReplayOrg(org, resolver{e}, served)
		return anchorPendingOnly(scratch, served, err)
	}); err != nil {
		return nil, err
	}
	if err := contains(scratch, hwm.HWM); err != nil {
		return nil, e.invited(ctx, pin.Org, err)
	}
	if scratch.Len() == 0 {
		return nil, errNoOrgLog
	}
	return scratch, nil
}

// anchorPendingOnly passes every error of a replay of served except the replayed log's own pending anchor, which
// re-anchoring repairs. A replay that validated every served entry ends without error or with exactly that state
// (logs.ErrAnchorPending from Pending: Replay stops at the first entry it rejects and does not append it). A replay
// that stopped before the end of served returns its error, also when that is logs.ErrAnchorPending (an org-vault
// entry whose org log waits for an anchor, VL-7): the prefix is never taken for the log and compared with the
// high-water mark, where it would be a false rollback.
func anchorPendingOnly(replayed interface{ Len() uint64 }, served []*logs.Entry, err error) error {
	if replayed.Len() < uint64(len(served)) {
		return classify(err)
	}
	return nil
}

// staleSince applies logs.StaleSince with the identities of the own account.
func (e *Engine) staleSince(entries []*logs.Entry, since uint64) error {
	l := e.cfg.Account.Log()
	var all []crypto.Kid
	for _, ep := range l.Epochs() {
		all = append(all, ep.Identity.Kid())
	}
	return logs.StaleSince(entries, since, l.Epoch().Identity.Kid(), all...)
}
