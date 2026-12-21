// Package emergency implements emergency access (spec/12-emergency-access.md, AP 3.6): the share envelopes of a
// setup (EA-6, EA-8), activation requests (EA-11, EA-12), the trustee's release decision with the waiting period on
// its own clock and the veto (EA-14…EA-18), release envelopes (EA-19) and the combination in the requester's client
// (EA-24). It is a strict package without I/O: callers pass validated account logs, keys and the clock.
//
// The secret S is the secret of an emergency authority in the owner's account log (kind "emergency", 03 AL-13,
// AL-14). The server is an adversary: every input from it (envelopes, request wires) is checked here against the
// owner's validated log, and the waiting period never depends on a time the server reports.
package emergency

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Error is the type of every error returned by this package.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

const (
	// ErrSetup reports that the owner's validated log has no emergency authority with the given id.
	ErrSetup Error = "emergency: no such emergency authority"
	// ErrVetoed reports that the emergency authority was removed (the owner's veto or revocation, EA-21).
	ErrVetoed Error = "emergency: emergency access was revoked by the owner"
	// ErrNotTrustee reports an account that is not a listed trustee (with that genesis kid), or the requester itself
	// where another trustee is required (EA-18).
	ErrNotTrustee Error = "emergency: not a trustee of this emergency authority"
	// ErrRequest reports a request that does not decode or does not verify (EA-12).
	ErrRequest Error = "emergency: invalid request"
	// ErrSuperseded reports a request signed by an identity the requester's validated log shows superseded (EA-30).
	ErrSuperseded Error = "emergency: the request was signed by a superseded identity of the requester"
	// ErrEnvelope reports a share or release envelope that does not open with the expected sender and context.
	ErrEnvelope Error = "emergency: invalid share envelope"
	// ErrReleased reports a request the trustee already released its share for (EA-18: at most once per request).
	ErrReleased Error = "emergency: the share was already released for this request"
	// ErrWaiting reports a release before the waiting period ended on the trustee's own clock (EA-15).
	ErrWaiting Error = "emergency: the waiting period has not ended"
	// ErrExpired reports a request whose release window ended on the trustee's own clock (EA-31).
	ErrExpired Error = "emergency: the request expired"
	// ErrShares reports too few shares, or shares that do not combine to the recorded authority (EA-24).
	ErrShares Error = "emergency: the shares do not reconstruct the emergency authority"
	// ErrState reports a caller error: an identity that is not the owner's at the setup, a trustee list that
	// differs from the record.
	ErrState Error = "emergency: invalid setup input"
)

// Limits and labels.
const (
	// SecretSize is the size of the emergency secret S (EA-3).
	SecretSize = 32
	// MaxRequestSize bounds a request wire before it is decoded. The wire carries a hybrid signature of the owner's
	// identity, so the bound leaves room for a later generation (28 CM-20: about 4.9 KiB in the test generation).
	MaxRequestSize = 8192
	// ReleaseWindow is how long after the waiting period a trustee may still release for a request, on its own
	// clock from its first sight (EA-31; the server lets a request expire after created_at + wait + this window).
	ReleaseWindow = 30 * 24 * 3600
	// Version is the request format version.
	Version = 1

	labelRequest   = "emergency-request"
	labelRequestID = "emergency-request-id"
	opShare        = "shamir-share"
	opRelease      = "shamir-release"
)

// Trustee is a trustee as the owner's client resolved it: the pinned AccountRef and the current identity bundle.
type Trustee struct {
	Ref      logs.AccountRef
	Identity *crypto.Bundle
}

// ShareEnvelope is the share envelope of one trustee (EA-6).
type ShareEnvelope struct {
	Trustee  logs.AccountRef
	Index    uint64
	Envelope []byte
}

// Share is one Shamir share with its index (1…n).
type Share struct {
	Index uint64
	Y     crypto.Secret
}

// shareCtx is the ctx of a share envelope (02 §10 op "shamir-share").
type shareCtx struct {
	Op        string    `cbor:"op"`
	Account   logs.ID   `cbor:"account"`
	Authority logs.ID   `cbor:"authority"`
	Entry     logs.Hash `cbor:"entry"`
	Index     uint64    `cbor:"index"`
}

// releaseCtx is the ctx of a release envelope (02 §10 op "shamir-release").
type releaseCtx struct {
	Op        string    `cbor:"op"`
	Account   logs.ID   `cbor:"account"`
	Authority logs.ID   `cbor:"authority"`
	Request   logs.Hash `cbor:"request"`
	Index     uint64    `cbor:"index"`
}

// payload is the payload of share and release envelopes.
type payload struct {
	Share []byte `cbor:"share"`
}

// must unwraps results that can only fail on programming errors (inputs this package prepared and bounded).
func must[T any](v T, err error) T {
	if err != nil {
		panic("emergency: internal invariant violated")
	}
	return v
}

func mustCBOR(v any) []byte { return must(cbor.Marshal(v)) }

// setup returns the active emergency authority with the given id of the owner's validated log.
func setup(owner *logs.AccountLog, authority logs.ID) (*logs.Authority, error) {
	a, ok := owner.Authority(authority)
	if !ok {
		return nil, ErrSetup
	}
	if a.Kind != logs.AuthorityEmergency {
		return nil, ErrSetup
	}
	if a.Removed {
		return nil, ErrVetoed
	}
	return a, nil
}

// SealShares splits S and seals one share to each trustee (EA-6). identity must be the owner's identity in force at
// the authority's add-authority entry, trustees exactly the record's list in its order.
func SealShares(identity *crypto.AuthorityKeys, owner *logs.AccountLog, authority logs.ID, secret crypto.Secret,
	trustees []Trustee) ([]ShareEnvelope, error) {
	a, err := setup(owner, authority)
	if err != nil {
		return nil, err
	}
	if err := checkSender(identity, owner, a); err != nil {
		return nil, err
	}
	p := a.Emergency
	if len(trustees) != len(p.Trustees) {
		return nil, ErrState
	}
	for i, t := range trustees {
		if t.Ref != p.Trustees[i] {
			return nil, ErrState
		}
	}
	if len(secret) != SecretSize {
		return nil, ErrState
	}
	// AL-13 bounds threshold and trustees (2 ≤ k ≤ n ≤ 16), so the split cannot fail.
	shares := must(crypto.SplitSecret(secret, int(p.Threshold), len(trustees))) //nolint:gosec // G115: AL-13
	out := make([]ShareEnvelope, len(trustees))
	for i, t := range trustees {
		x := uint64(shares[i].X)
		ctx := mustCBOR(shareCtx{Op: opShare, Account: owner.Account(), Authority: authority, Entry: a.AddedEntry, Index: x})
		env := must(crypto.SCSeal(identity, t.Identity, ctx, mustCBOR(payload{Share: shares[i].Y})))
		out[i] = ShareEnvelope{Trustee: t.Ref, Index: x, Envelope: env}
	}
	return out, nil
}

// checkSender requires identity to be the owner's identity at the authority's add-authority entry (ID-K3).
func checkSender(identity *crypto.AuthorityKeys, owner *logs.AccountLog, a *logs.Authority) error {
	info, _ := owner.IdentityAt(logs.LogRef{Seq: a.Added, Hash: a.AddedEntry}) // the entry is in the copy
	if info.Bundle.Kid() != identity.Kid() {
		return ErrState
	}
	return nil
}

// OpenShare opens the trustee me's share envelope (EA-8): the authority is active in the owner's validated log and
// lists me (account and genesis kid); the sender is the owner's identity at the add-authority entry; the ctx is
// exact. identities are me's own identities (current first, then superseded ones); the envelope opens with the one
// it names.
func OpenShare(identities []*crypto.AuthorityKeys, owner *logs.AccountLog, authority logs.ID, me logs.AccountRef,
	env []byte) (Share, error) {
	a, err := setup(owner, authority)
	if err != nil {
		return Share{}, err
	}
	x, ok := a.Emergency.Index(me)
	if !ok {
		return Share{}, ErrNotTrustee
	}
	info, _ := owner.IdentityAt(logs.LogRef{Seq: a.Added, Hash: a.AddedEntry}) // the entry is in the copy
	ctx := mustCBOR(shareCtx{Op: opShare, Account: owner.Account(), Authority: authority, Entry: a.AddedEntry, Index: x})
	y, err := openAny(identities, info.Bundle, ctx, env)
	if err != nil {
		return Share{}, err
	}
	return Share{Index: x, Y: y}, nil
}

// openAny opens an envelope with the first identity that it is addressed to and decodes the share payload.
func openAny(identities []*crypto.AuthorityKeys, sender *crypto.Bundle, ctx, env []byte) (crypto.Secret, error) {
	for _, id := range identities {
		pt, err := crypto.SCOpen(id, sender, ctx, env)
		if err != nil {
			continue
		}
		return decodeShare(pt)
	}
	return nil, ErrEnvelope
}

// decodeShare decodes a share payload of exactly SecretSize bytes.
func decodeShare(pt []byte) (crypto.Secret, error) {
	var p payload
	if err := cbor.Unmarshal(pt, &p); err != nil {
		return nil, ErrEnvelope
	}
	if len(p.Share) != SecretSize {
		return nil, ErrEnvelope
	}
	return crypto.Secret(p.Share), nil
}
