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
// requester is a listed trustee with its genesis kid; its log contains ref and the identity there signed. The
// identity at ref must be the requester's current one in this copy (EA-30): a request signed by a superseded
// identity is ErrSuperseded, so that a leaked old identity key cannot request in the trustee's name.
func VerifyRequest(wire []byte, owner, requester *logs.AccountLog) (*Request, error) {
	r, info, err := verifyRequest(wire, owner, requester)
	if err != nil {
		return nil, err
	}
	if info.Superseded {
		return nil, ErrSuperseded
	}
	return r, nil
}

// VerifyOwnRequest is VerifyRequest for the requester's own request, checked against its own log (EA-24, EA-30): an
// identity the requester superseded after it requested is accepted, because the releases it combines were sealed
// to the identity that was current when the trustees released.
func VerifyOwnRequest(wire []byte, owner, me *logs.AccountLog) (*Request, error) {
	r, _, err := verifyRequest(wire, owner, me)
	return r, err
}

// verifyRequest checks EA-12 and returns the request with the requester's identity at ref.
func verifyRequest(wire []byte, owner, requester *logs.AccountLog) (*Request, logs.IdentityInfo, error) {
	r, err := ParseRequest(wire)
	if err != nil {
		return nil, logs.IdentityInfo{}, err
	}
	if r.Account != owner.Account() {
		return nil, logs.IdentityInfo{}, ErrRequest
	}
	a, err := setup(owner, r.Authority)
	if err != nil {
		return nil, logs.IdentityInfo{}, err
	}
	if r.Entry != a.AddedEntry {
		return nil, logs.IdentityInfo{}, ErrRequest
	}
	if _, ok := a.Emergency.Index(r.Requester); !ok {
		return nil, logs.IdentityInfo{}, ErrNotTrustee
	}
	if requester.Ref() != r.Requester {
		return nil, logs.IdentityInfo{}, ErrRequest
	}
	info, err := requester.IdentityAt(r.Ref)
	if err != nil {
		return nil, logs.IdentityInfo{}, ErrRequest
	}
	var w requestWire
	_ = cbor.Unmarshal(wire, &w)           // decoded by ParseRequest
	sig, _ := crypto.ParseSignature(w.Sig) // checked by ParseRequest
	if err := crypto.Verify(info.Bundle, labelRequest, w.Request, sig); err != nil {
		return nil, logs.IdentityInfo{}, ErrRequest
	}
	return r, info, nil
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
// other than the requester, and its own clock reached first sight plus the waiting period but not that plus the
// release window (EA-31). seen is me's recorded first sight; now is me's clock. The server's time plays no part.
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
	if now >= at+ReleaseWindow {
		return ErrExpired
	}
	return nil
}

// SealRelease seals trustee's share to the requester's identity (EA-19). identity is the trustee's current
// identity; requester is the requester's current identity in the trustee's freshly synced copy (EA-30: VerifyRequest
// accepted r only while the identity at r.Ref is not superseded, so both are the same).
func SealRelease(identity *crypto.AuthorityKeys, r *Request, share Share, requester *crypto.Bundle) []byte {
	ctx := mustCBOR(releaseCtx{Op: opRelease, Account: r.Account, Authority: r.Authority, Request: r.Hash(),
		Index: share.Index})
	return must(crypto.SCSeal(identity, requester, ctx, mustCBOR(payload{Share: share.Y})))
}

// OpenRelease opens a release for the requester's own request r (EA-24): senders are the identities (current and
// superseded) of the trustee whose index the release names, identities the requester's own identities (current
// and superseded). Either side may have rotated between the release and the combination; the envelope names the
// kids it was sealed with.
func OpenRelease(identities []*crypto.AuthorityKeys, r *Request, index uint64, senders []*crypto.Bundle, env []byte) (
	Share, error) {
	ctx := mustCBOR(releaseCtx{Op: opRelease, Account: r.Account, Authority: r.Authority, Request: r.Hash(),
		Index: index})
	for _, sender := range senders {
		y, err := openAny(identities, sender, ctx, env)
		if err != nil {
			continue
		}
		return Share{Index: index, Y: y}, nil
	}
	return Share{}, ErrEnvelope
}

// Combine reconstructs S from the shares (EA-10, EA-24) and checks it against the recorded emergency authority:
// the derived kid must be the recorded one. The binding tag is checked when the authority is used
// (account.JoinEmergency, AB-2). Shares with an index outside 1…n or of the wrong size are skipped, and of several
// shares with the same index only the first counts (callers pass their own share first). If there are more than k,
// every k-subset is tried in order until one derives the recorded kid (at most C(16, 8) subsets): a duplicate or a
// wrong share from a malicious trustee costs nothing while k correct shares are among them.
func Combine(owner *logs.AccountLog, r *Request, shares []Share) (crypto.Secret, error) {
	a, err := setup(owner, r.Authority)
	if err != nil {
		return nil, err
	}
	parts := distinct(shares, uint64(len(a.Emergency.Trustees)))
	k := int(a.Emergency.Threshold) //nolint:gosec // G115: AL-13 bounds it to 2…16
	kid, g := a.Kid(), a.Bundle.B.Generation()
	found := subsets(parts, k, make([]crypto.Share, 0, k), func(c []crypto.Share) crypto.Secret {
		secret := must(crypto.CombineShares(c))                               // k ≥ 2 distinct indices in 1…16, 32 bytes each
		keys := must(crypto.DeriveAuthorityKeysOf(g, secret, r.Authority[:])) // the recorded generation (GN-7)
		if keys.Kid() != kid {
			secret.Wipe()
			return nil
		}
		return secret
	})
	if found == nil { // also fewer than k usable shares: no subset
		return nil, ErrShares
	}
	return found, nil
}

// distinct returns the usable shares: index in 1…n, SecretSize bytes, the first share of each index.
func distinct(shares []Share, n uint64) []crypto.Share {
	var out []crypto.Share
	seen := map[uint64]bool{}
	for _, s := range shares {
		if s.Index == 0 {
			continue
		}
		if s.Index > n {
			continue
		}
		if len(s.Y) != SecretSize {
			continue
		}
		if seen[s.Index] {
			continue
		}
		seen[s.Index] = true
		out = append(out, crypto.Share{X: byte(s.Index), Y: s.Y}) //nolint:gosec // G115: 1 <= Index <= n <= logs.MaxTrustees, checked above
	}
	return out
}

// subsets calls f with every k-subset of parts that extends pick, in lexicographic order, and returns the first
// secret f returns (nil if none).
func subsets(parts []crypto.Share, k int, pick []crypto.Share, f func([]crypto.Share) crypto.Secret) crypto.Secret {
	if len(pick) == k {
		return f(pick)
	}
	for i := range parts {
		if s := subsets(parts[i+1:], k, append(pick, parts[i]), f); s != nil {
			return s
		}
	}
	return nil
}
