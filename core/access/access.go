// Package access implements access requests, break-glass decisions and the expiry of temporary grants
// (spec/15-temporary-access.md, AP 3.10): the signed request format (AR-1, AR-2), its verification against the
// validated vault, org and requester logs (AR-3), the status of a request (AR-3, AR-7), the break-glass release
// decision with the waiting period on the releasing admin's own clock and the veto (BG-4, BG-5), and which grants
// have expired by a client's clock (TG-5, TG-6). It is a strict package without I/O: callers pass validated logs,
// keys and the clock.
//
// The server is an adversary: every request wire it serves is checked here against validated logs, and no decision
// depends on a time the server reports.
package access

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/text"
)

// Error is the type of every error returned by this package.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

const (
	// ErrRequest reports a request that does not decode, has values out of range, names another vault or a vault
	// that is not org-owned, or does not verify (AR-1, AR-3).
	ErrRequest Error = "access: invalid access request"
	// ErrNotMember reports a requester that is not a current member of the vault's org with the AccountRef of its
	// membership (AR-3).
	ErrNotMember Error = "access: the requester is not a member of the vault's org"
	// ErrGranted reports a request that a grant of the vault log names already (AR-7).
	ErrGranted Error = "access: the request was granted already"
	// ErrPrincipal reports a requester that is an active principal of the vault already.
	ErrPrincipal Error = "access: the requester has access already"
	// ErrExpired reports a request at or after its expiry by the client's own clock (AR-7).
	ErrExpired Error = "access: the request has expired"
	// ErrVetoed reports a break-glass request whose setup ended (the veto, BG-2) or was replaced after the first
	// sight, or that has no matching setup (BG-3).
	ErrVetoed Error = "access: no break-glass setup in force for this request (ended or vetoed)"
	// ErrWaiting reports a release before the waiting period ended on the client's own clock (BG-5).
	ErrWaiting Error = "access: the waiting period has not ended"
)

// Limits, modes and labels (15 §2).
const (
	// Version is the request format version.
	Version = 1
	// MaxRequestSize bounds a request wire before it is decoded (AR-1).
	MaxRequestSize = 16 << 10
	// MaxReason bounds the reason in bytes (AR-1).
	MaxReason = 256
	// RequestLifetime is the lifetime of a request: expiry − time is at most this (AR-1, AR-2).
	RequestLifetime = 7 * 24 * 3600

	// ModeRequest is an ordinary access request (§2); ModeBreakGlass a break-glass request (§3).
	ModeRequest    = "request"
	ModeBreakGlass = "breakglass"

	labelRequest   = "access-request"
	labelRequestID = "access-request-id"
)

// Status of a verified request against the validated vault log (AR-3, BG-3).
const (
	StatusOpen    = "open"
	StatusGranted = "granted"
	StatusMember  = "member"
	StatusExpired = "expired"
	// StatusNoSetup: a break-glass request without an active setup of the requester with the request's role, or
	// filed before the entry of that setup (BG-3).
	StatusNoSetup = "no-setup"
)

// Request is an access request (15 §2).
type Request struct {
	V         uint64          `cbor:"v"`
	Vault     logs.ID         `cbor:"vault"`
	Requester logs.AccountRef `cbor:"requester"`
	Ref       logs.LogRef     `cbor:"ref"`
	Mode      string          `cbor:"mode"`
	Role      logs.Role       `cbor:"role"`
	Until     uint64          `cbor:"until,omitempty"`
	Reason    string          `cbor:"reason"`
	Nonce     logs.ID         `cbor:"nonce"`
	Time      uint64          `cbor:"time"`
	Expiry    uint64          `cbor:"expiry"`
}

// wire is what the server stores: the encoded request and the requester's signature over it.
type wire struct {
	Request []byte `cbor:"request"`
	Sig     []byte `cbor:"sig"`
}

// Params are the requester's choices for a new request.
type Params struct {
	Vault  logs.ID
	Mode   string
	Role   logs.Role
	Until  uint64 // 0: no expiry requested
	Reason string
}

// must unwraps results that can only fail on programming errors (inputs this package prepared and bounded).
func must[T any](v T, err error) T {
	if err != nil {
		panic("access: internal invariant violated")
	}
	return v
}

func mustCBOR(v any) []byte { return must(cbor.Marshal(v)) }

// Hash returns request_hash = H(LABEL("access-request-id") ‖ CBOR(request)) (15 §2).
func (r *Request) Hash() logs.Hash {
	return logs.Hash(crypto.Hash(crypto.Label(labelRequestID), mustCBOR(r)))
}

// NewRequest builds and signs a request of account me (AR-2): identity is me's identity in force at ref, its own
// account-log position; nonce fresh, time = now, expiry = now + RequestLifetime. Parameters out of range are
// ErrRequest.
func NewRequest(identity *crypto.AuthorityKeys, me logs.AccountRef, ref logs.LogRef, p Params, now uint64) (*Request,
	[]byte, error) {
	r := &Request{V: Version, Vault: p.Vault, Requester: me, Ref: ref, Mode: p.Mode, Role: p.Role, Until: p.Until,
		Reason: p.Reason, Nonce: logs.NewID(), Time: now, Expiry: now + RequestLifetime}
	if err := check(r); err != nil {
		return nil, nil, err
	}
	enc := mustCBOR(r)
	sig := must(identity.Sign(labelRequest, enc))
	return r, mustCBOR(wire{Request: enc, Sig: sig.Bytes()}), nil
}

// ParseRequest decodes a request wire strictly (size limit before decoding, canonical CBOR, no unknown keys,
// version 1, AR-1 ranges, a signature container). It does not verify the signature: the caller fetches the
// requester's log named in the request and calls Verify.
func ParseRequest(b []byte) (*Request, error) {
	if len(b) > MaxRequestSize {
		return nil, ErrRequest
	}
	var w wire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, ErrRequest
	}
	var r Request
	if err := cbor.Unmarshal(w.Request, &r); err != nil {
		return nil, ErrRequest
	}
	if r.V != Version {
		return nil, ErrRequest
	}
	if err := check(&r); err != nil {
		return nil, err
	}
	if _, err := crypto.ParseSignature(w.Sig); err != nil {
		return nil, ErrRequest
	}
	return &r, nil
}

// check enforces the ranges of AR-1: mode, role read or write, reason NFC and short, time < expiry ≤ time +
// RequestLifetime, until within the grant lifetime and never with mode breakglass.
func check(r *Request) error {
	switch r.Mode {
	case ModeRequest, ModeBreakGlass:
	default:
		return ErrRequest
	}
	switch r.Role {
	case logs.RoleRead, logs.RoleWrite:
	default:
		return ErrRequest
	}
	if len(r.Reason) > MaxReason {
		return ErrRequest
	}
	if text.CheckNFC(r.Reason) != nil {
		return ErrRequest
	}
	if r.Expiry <= r.Time {
		return ErrRequest
	}
	if r.Expiry > r.Time+RequestLifetime { // a time near 2^64 wraps the bound and is refused
		return ErrRequest
	}
	return checkUntil(r)
}

// checkUntil enforces AR-1 for until: absent, or time < until ≤ time + MaxGrantLifetime and mode request.
func checkUntil(r *Request) error {
	if r.Until == 0 {
		return nil
	}
	if r.Mode == ModeBreakGlass {
		return ErrRequest
	}
	if r.Until <= r.Time {
		return ErrRequest
	}
	if r.Until > r.Time+logs.MaxGrantLifetime { // a time near 2^64 wraps the bound and is refused
		return ErrRequest
	}
	return nil
}

// Verify parses a request wire and checks AR-3 against the validated logs: the request names the vault, the vault
// is owned by the org of o, the requester is a current member of that org with exactly the AccountRef of its
// membership (account and genesis kid, SR-5), requester is that account's validated log, it contains ref and the
// identity in force there signed the request.
func Verify(b []byte, v *logs.VaultLog, o *logs.OrgLog, requester *logs.AccountLog) (*Request, error) {
	r, err := ParseRequest(b)
	if err != nil {
		return nil, err
	}
	if r.Vault != v.Vault() {
		return nil, ErrRequest
	}
	org := v.Owner().Org
	if org == nil {
		return nil, ErrRequest
	}
	if o.ID().ID != org.Org {
		return nil, ErrRequest
	}
	if err := Member(o, r.Requester); err != nil {
		return nil, err
	}
	if requester.Ref() != r.Requester {
		return nil, ErrRequest
	}
	info, err := requester.IdentityAt(r.Ref)
	if err != nil {
		return nil, ErrRequest
	}
	var w wire
	_ = cbor.Unmarshal(b, &w)              // decoded by ParseRequest
	sig, _ := crypto.ParseSignature(w.Sig) // checked by ParseRequest
	if err := crypto.Verify(info.Bundle, labelRequest, w.Request, sig); err != nil {
		return nil, ErrRequest
	}
	return r, nil
}

// Member checks that ref is a current member of the org with the AccountRef of its membership (AR-3, SR-5); a
// client checks it before it fetches the requester's account log.
func Member(o *logs.OrgLog, ref logs.AccountRef) error {
	m, ok := o.Member(ref.Account)
	if !ok {
		return ErrNotMember
	}
	if m.RoleAt(o.Head().Seq) == logs.OrgNone {
		return ErrNotMember
	}
	if m.Ref != ref {
		return ErrNotMember
	}
	return nil
}

// Status returns the status of a verified request against the validated vault log at the client's clock now
// (AR-3, AR-7, BG-3): granted (a grant names it), member (the requester is an active principal), expired (now at
// or after expiry), no-setup (a break-glass request without an active setup of the requester with its role whose
// entry time is at most the request's time), or open.
func Status(v *logs.VaultLog, r *Request, now uint64) string {
	if _, ok := v.GrantedRequest(r.Hash()); ok {
		return StatusGranted
	}
	if role, _ := v.RoleAt(r.Requester.Account, v.Head()); role != logs.RoleNone {
		return StatusMember
	}
	if now >= r.Expiry {
		return StatusExpired
	}
	if r.Mode != ModeBreakGlass {
		return StatusOpen
	}
	bg, _ := v.BreakGlass(r.Requester.Account) // without a setup the role is empty, never a request's role (AR-1)
	if bg.Role != r.Role || r.Time < bg.Time {
		return StatusNoSetup // filed before the setup's entry: under an earlier setup or none (BG-2, BG-3)
	}
	return StatusOpen
}

// statusErr maps a status other than open to its error (open has none).
var statusErr = map[string]error{
	StatusGranted: ErrGranted,
	StatusMember:  ErrPrincipal,
	StatusExpired: ErrExpired,
	StatusNoSetup: ErrVetoed,
}

// Open returns nil for an open request and the error of its status otherwise (AR-4: only an open request is
// approved).
func Open(v *logs.VaultLog, r *Request, now uint64) error {
	return statusErr[Status(v, r, now)]
}

// ReleaseTime returns the time on the releasing client's own clock from which it may release a break-glass request
// it first saw at seen under the setup at seq setup (BG-4, BG-5): seen plus the setup's waiting period. A request
// whose setup is no longer the active one is ErrVetoed.
func ReleaseTime(v *logs.VaultLog, r *Request, setup, seen uint64) (uint64, error) {
	if r.Mode != ModeBreakGlass {
		return 0, ErrRequest
	}
	bg, _ := v.BreakGlass(r.Requester.Account) // without a setup Seq is 0, never the seq of a setup entry
	if bg.Seq != setup {
		return 0, ErrVetoed
	}
	return seen + bg.Wait, nil
}

// MayRelease decides whether a vault admin's client may release a break-glass request now (BG-5): the request is
// open (not granted, the requester no principal, before expiry, an active setup with its role), the setup recorded
// at first sight is still the active one (no veto, BG-2), and the client's own clock reached first sight plus the
// waiting period. v must be the vault log the client has just synced. The server's time plays no part.
func MayRelease(v *logs.VaultLog, r *Request, setup, seen, now uint64) error {
	if err := Open(v, r, now); err != nil {
		return err
	}
	at, err := ReleaseTime(v, r, setup, seen)
	if err != nil {
		return err
	}
	if now < at {
		return ErrWaiting
	}
	return nil
}

// Expired returns the principals active at the head of the validated vault log whose temporary grant has expired
// by the client's clock now (until ≤ now, TG-6), sorted by id: the principals a vault admin's client revokes.
func Expired(v *logs.VaultLog, now uint64) []logs.ID {
	var out []logs.ID
	for _, p := range v.Principals() {
		if expired(p.Until, now) {
			out = append(out, p.ID)
		}
	}
	return out
}

// GrantExpired reports whether account holds a temporary grant at the head of the validated vault log that has
// expired by the client's clock now (TG-5), and returns its until (0 for none or a permanent grant).
func GrantExpired(v *logs.VaultLog, account logs.ID, now uint64) (uint64, bool) {
	p, ok := v.Principal(account)
	if !ok {
		return 0, false
	}
	if p.RoleAt(v.Head().Seq) == logs.RoleNone {
		return 0, false
	}
	return p.Until, expired(p.Until, now)
}

// expired reports whether a grant with until has expired at now (0: permanent).
func expired(until, now uint64) bool {
	if until == 0 {
		return false
	}
	return until <= now
}
