package emergency

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Request is an activation request (12 §4, EA-11).
type Request struct {
	V         uint64          `cbor:"v"`
	Account   logs.ID         `cbor:"account"`
	Authority logs.ID         `cbor:"authority"`
	Entry     logs.Hash       `cbor:"entry"`
	Requester logs.AccountRef `cbor:"requester"`
	Ref       logs.LogRef     `cbor:"ref"`
	Nonce     logs.ID         `cbor:"nonce"`
	Time      uint64          `cbor:"time"`
}

// requestWire is what the server stores: the encoded request and the requester's signature over it.
type requestWire struct {
	Request []byte `cbor:"request"`
	Sig     []byte `cbor:"sig"`
}

// Hash returns request_hash = H(LABEL("emergency-request-id") ‖ CBOR(request)) (12 §4).
func (r *Request) Hash() logs.Hash {
	return logs.Hash(crypto.Hash(crypto.Label(labelRequestID), mustCBOR(r)))
}

// NewRequest builds and signs the request of trustee me for the emergency authority of the owner's validated log
// (EA-11). identity is me's identity in force at ref, me's own account-log position.
func NewRequest(identity *crypto.AuthorityKeys, me logs.AccountRef, ref logs.LogRef, owner *logs.AccountLog,
	authority logs.ID, now uint64) (*Request, []byte, error) {
	a, err := setup(owner, authority)
	if err != nil {
		return nil, nil, err
	}
	if _, ok := a.Emergency.Index(me); !ok {
		return nil, nil, ErrNotTrustee
	}
	r := &Request{V: Version, Account: owner.Account(), Authority: authority, Entry: a.AddedEntry, Requester: me,
		Ref: ref, Nonce: logs.NewID(), Time: now}
	sig := must(identity.Sign(labelRequest, mustCBOR(r)))
	return r, mustCBOR(requestWire{Request: mustCBOR(r), Sig: sig.Bytes()}), nil
}

// ParseRequest decodes a request wire strictly (size limit before decoding, canonical CBOR, no unknown keys,
// version 1). It does not verify the signature: the caller fetches the requester's log named in the request and
// calls Verify.
func ParseRequest(wire []byte) (*Request, error) {
	if len(wire) > MaxRequestSize {
		return nil, ErrRequest
	}
	var w requestWire
	if err := cbor.Unmarshal(wire, &w); err != nil {
		return nil, ErrRequest
	}
	var r Request
	if err := cbor.Unmarshal(w.Request, &r); err != nil {
		return nil, ErrRequest
	}
	if r.V != Version {
		return nil, ErrRequest
	}
	if _, err := crypto.ParseSignature(w.Sig); err != nil {
		return nil, ErrRequest
	}
	return &r, nil
}

// VerifyRequest parses a request wire and checks EA-12 against the owner's validated log and the requester's
// validated log: the request names the owner, an active emergency authority and the entry that added it; the
// requester is a listed trustee with its genesis kid; its log contains ref and the identity there signed.
func VerifyRequest(wire []byte, owner, requester *logs.AccountLog) (*Request, error) {
	r, err := ParseRequest(wire)
	if err != nil {
		return nil, err
	}
	if r.Account != owner.Account() {
		return nil, ErrRequest
	}
	a, err := setup(owner, r.Authority)
	if err != nil {
		return nil, err
	}
	if r.Entry != a.AddedEntry {
		return nil, ErrRequest
	}
	if _, ok := a.Emergency.Index(r.Requester); !ok {
		return nil, ErrNotTrustee
	}
	if requester.Ref() != r.Requester {
		return nil, ErrRequest
	}
	info, err := requester.IdentityAt(r.Ref)
	if err != nil {
		return nil, ErrRequest
	}
	var w requestWire
	_ = cbor.Unmarshal(wire, &w)           // decoded by ParseRequest
	sig, _ := crypto.ParseSignature(w.Sig) // checked by ParseRequest
	if err := crypto.Verify(info.Bundle, labelRequest, w.Request, sig); err != nil {
		return nil, ErrRequest
	}
	return r, nil
}

// ReleaseTime returns the time on the trustee's own clock from which it may release: its own first sight of the
// request plus the waiting period of the record (EA-14, EA-15).
func ReleaseTime(owner *logs.AccountLog, r *Request, seen uint64) (uint64, error) {
	a, err := setup(owner, r.Authority)
	if err != nil {
		return 0, err
	}
	return seen + a.Emergency.Wait, nil
}

// MayRelease decides whether trustee me may release its share for request r (EA-15, EA-16, EA-18): the emergency
// authority is still active in the owner's freshly synced log (otherwise the owner vetoed), me is a listed trustee
// other than the requester, and its own clock reached first sight plus the waiting period. seen is me's recorded
// first sight; now is me's clock. The server's time plays no part.
func MayRelease(owner *logs.AccountLog, r *Request, me logs.AccountRef, seen, now uint64) error {
	at, err := ReleaseTime(owner, r, seen)
	if err != nil {
		return err
	}
	if r.Requester == me {
		return ErrNotTrustee
	}
	a, _ := owner.Authority(r.Authority) // setup checked it
	if _, ok := a.Emergency.Index(me); !ok {
		return ErrNotTrustee
	}
	if now < at {
		return ErrWaiting
	}
	return nil
}

// SealRelease seals trustee's share to the requester's identity (EA-19). identity is the trustee's current
// identity; requester is the requester's identity at r.Ref.
func SealRelease(identity *crypto.AuthorityKeys, r *Request, share Share, requester *crypto.Bundle) []byte {
	ctx := mustCBOR(releaseCtx{Op: opRelease, Account: r.Account, Authority: r.Authority, Request: r.Hash(),
		Index: share.Index})
	return must(crypto.SCSeal(identity, requester, ctx, mustCBOR(payload{Share: share.Y})))
}

// OpenRelease opens a release for the requester's own request r (EA-24): sender is the identity of the trustee
// whose index the release names, identity is the requester's identity at r.Ref.
func OpenRelease(identity *crypto.AuthorityKeys, r *Request, index uint64, sender *crypto.Bundle, env []byte) (Share,
	error) {
	ctx := mustCBOR(releaseCtx{Op: opRelease, Account: r.Account, Authority: r.Authority, Request: r.Hash(),
		Index: index})
	y, err := openAny([]*crypto.AuthorityKeys{identity}, sender, ctx, env)
	if err != nil {
		return Share{}, err
	}
	return Share{Index: index, Y: y}, nil
}

// Combine reconstructs S from the threshold's worth of shares (the first k of the given ones, distinct indices
// of listed trustees) and checks it against the recorded emergency authority (EA-24): the derived kid must be the
// recorded one. The binding tag is checked when the authority is used (account.JoinEmergency, AB-2).
func Combine(owner *logs.AccountLog, r *Request, shares []Share) (crypto.Secret, error) {
	a, err := setup(owner, r.Authority)
	if err != nil {
		return nil, err
	}
	k := a.Emergency.Threshold
	if uint64(len(shares)) < k {
		return nil, ErrShares
	}
	parts := make([]crypto.Share, k)
	for i := range parts {
		s := shares[i]
		if s.Index > uint64(len(a.Emergency.Trustees)) {
			return nil, ErrShares
		}
		if len(s.Y) != SecretSize {
			return nil, ErrShares
		}
		parts[i] = crypto.Share{X: byte(s.Index), Y: s.Y}
	}
	secret, err := crypto.CombineShares(parts) // index 0 and duplicate indices fail here
	if err != nil {
		return nil, ErrShares
	}
	keys := must(crypto.DeriveAuthorityKeys(secret, r.Authority[:])) // 32 bytes
	if keys.Kid() != a.Kid() {
		return nil, ErrShares
	}
	return secret, nil
}
