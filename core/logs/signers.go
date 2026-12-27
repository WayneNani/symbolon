package logs

import (
	"bytes"
	"cmp"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Resolver gives the replay of org and vault logs access to the logs they reference (SR-2, VL-1, VL-3, VL-7). The
// resolver is responsible for pinning (PN-1…PN-4); Directory is the standard implementation.
type Resolver interface {
	// Account returns the client's validated copy of the account log with this id.
	Account(id ID) (*AccountLog, error)
	// Org returns the client's validated copy of the org log identified by ref.
	Org(ref OrgRef) (*OrgLog, error)
}

// resolved is a signature of an org- or vault-log entry together with its signer element and identity (SR-2).
type resolved struct {
	Signer
	sig  SignerSig
	info IdentityInfo
	acct *AccountLog
}

// signerSet validates the signers of an org- or vault-log entry: LV-3 (one element per signature, sorted by
// account), SR-2 (each ref is in the signer's validated account log and its identity there has a signature's kid)
// and SR-3 (ref.seq never decreases per account). Signatures are not verified here.
type signerSet struct {
	res     Resolver
	lastRef map[ID]uint64
}

func newSignerSet(res Resolver) signerSet { return signerSet{res: res, lastRef: map[ID]uint64{}} }

// resolve pairs signatures with signer elements.
func (ss *signerSet) resolve(e *Entry) ([]resolved, error) {
	if len(e.Signers) != len(e.Sigs) {
		return nil, fail("LV-3", e.Seq, ErrMalformed)
	}
	for i := 1; i < len(e.Signers); i++ {
		if !idLess(e.Signers[i-1].Account, e.Signers[i].Account) {
			return nil, fail("LV-3", e.Seq, ErrMalformed)
		}
	}
	out := make([]resolved, 0, len(e.Signers))
	for _, s := range e.Signers {
		r, err := ss.resolveOne(e, s)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return pairSigs(e, out)
}

// resolveOne resolves one signer element (SR-2, SR-3).
func (ss *signerSet) resolveOne(e *Entry, s Signer) (resolved, error) {
	acct, err := ss.res.Account(s.Account)
	if err != nil {
		return resolved{}, &RuleError{Rule: "SR-2", Seq: e.Seq, Err: ErrUnauthorised, Cause: err}
	}
	info, err := acct.IdentityAt(s.Ref) // ErrRollback or ErrFork in the signer's account log
	if err != nil {
		return resolved{}, err
	}
	if s.Ref.Seq < ss.lastRef[s.Account] {
		return resolved{}, fail("SR-3", e.Seq, ErrStaleIdentity)
	}
	return resolved{Signer: s, info: info, acct: acct}, nil
}

// pairSigs assigns each signature to the signer whose identity has its kid (SR-2). Signer accounts are distinct, so
// the pairing is unique.
func pairSigs(e *Entry, rs []resolved) ([]resolved, error) {
	for _, s := range e.Sigs {
		i := indexOfKid(rs, s.Kid)
		if i < 0 {
			return nil, fail("SR-2", e.Seq, ErrUnauthorised)
		}
		rs[i].sig = s
	}
	return rs, nil
}

// indexOfKid returns the index of the signer whose identity has kid k. Signature kids are unique (LV-4) and the
// numbers of signers and signatures are equal, so a signer left without a signature fails verification.
func indexOfKid(rs []resolved, k crypto.Kid) int {
	return slices.IndexFunc(rs, func(r resolved) bool { return r.info.Bundle.Kid() == k })
}

// commit records the signers' positions after the entry was accepted (SR-3).
func (ss *signerSet) commit(rs []resolved) {
	for _, r := range rs {
		ss.lastRef[r.Account] = r.Ref.Seq
	}
}

// bound checks SR-5: the account log that resolved a signer or author has the genesis kid of the AccountRef under
// which the referencing log admitted the account (org member, vault principal). Without it a server could serve a
// forged log for an admitted account that the verifier has not validated before and sign in its name.
func bound(rule string, seq uint64, admitted AccountRef, acct *AccountLog) error {
	if err := crypto.CheckPin(admitted.Genesis, acct.GenesisKid()); err != nil {
		return &RuleError{Rule: rule, Seq: seq, Err: ErrUnauthorised, Cause: err}
	}
	return nil
}

// verifyAll verifies the signatures of resolved signers over CBOR(EntryCore) (LV-5).
func verifyAll(e *Entry, rs []resolved) error {
	core := e.Core()
	for _, r := range rs {
		if err := verifySig(e, core, r.sig, r.info.Bundle); err != nil {
			return err
		}
	}
	return nil
}

// obligation is an object signed with a superseded identity that still needs an anchor (AN-1).
type obligation struct {
	account ID
	need    uint64 // seq of the rotate in the signer's account log
	seq     uint64 // seq of the object in this log
}

// anchors tracks AN-1 for one org or vault log.
type anchors struct{ open []obligation }

// observe updates the obligations after entry seq with its resolved signers was accepted: signers whose ref
// reaches the rotate anchor their earlier objects; signers with a superseded identity create obligations.
func (a *anchors) observe(seq uint64, rs []resolved) {
	for _, r := range rs {
		a.clear(r.Account, r.Ref.Seq)
	}
	for _, r := range rs {
		if r.info.Superseded {
			a.open = append(a.open, obligation{account: r.Account, need: r.info.ByRotateAt, seq: seq})
		}
	}
}

// clear removes the obligations of account that an object with ref seq ≥ need anchors.
func (a *anchors) clear(account ID, refSeq uint64) {
	kept := a.open[:0]
	for _, o := range a.open {
		if keepObligation(o, account, refSeq) {
			kept = append(kept, o)
		}
	}
	a.open = kept
}

func keepObligation(o obligation, account ID, refSeq uint64) bool {
	if o.account != account {
		return true
	}
	return o.need > refSeq
}

// revoked handles an entry by other principals rs that removes the signing rights of account or releases it (AN-1,
// AN-4): account's obligations are cleared. If a signer of that entry used a superseded identity itself, they pass
// to that signer instead (same objects, its rotate): they clear only with its anchor, or when it is released or loses
// its rights in turn. Otherwise a removed authority of the signer could make the objects usable before its own entry
// is anchored.
func (a *anchors) revoked(account ID, rs []resolved) {
	kept := a.open[:0]
	var passed []obligation
	for _, o := range a.open {
		if o.account != account {
			kept = append(kept, o)
			continue
		}
		for _, r := range rs {
			if r.info.Superseded {
				passed = append(passed, obligation{account: r.Account, need: r.info.ByRotateAt, seq: o.seq})
			}
		}
	}
	a.open = append(kept, passed...)
}

// Waiting is an object of an org or vault log that waits for the anchor of an account (AN-1).
type Waiting struct {
	Account ID     // the account whose anchor the object needs
	Seq     uint64 // the object's position in the log
}

// waiting returns the open obligations of accounts for which anchors reports false (accounts that hold no right to
// anchor), sorted by position and account, without duplicates.
func (a *anchors) waiting(anchors func(ID) bool) []Waiting {
	var out []Waiting
	for _, o := range a.open {
		if !anchors(o.account) {
			out = append(out, Waiting{Account: o.account, Seq: o.seq})
		}
	}
	slices.SortFunc(out, func(x, y Waiting) int { return cmp.Or(cmp.Compare(x.Seq, y.Seq), compareID(x.Account, y.Account)) })
	return slices.Compact(out)
}

// checkRelease checks the release list of an anchor (AN-4): accounts sorted and unique, each admitted to the log
// (a current or former member or principal) and without the right to anchor in the state after seq − 1.
func checkRelease(e *Entry, release []ID, admitted, anchors func(ID) bool) error {
	for i, id := range release {
		if i > 0 && !idLess(release[i-1], id) {
			return fail("AN-4", e.Seq, ErrMalformed)
		}
		if !admitted(id) {
			return fail("AN-4", e.Seq, ErrMalformed)
		}
		if anchors(id) {
			return fail("AN-4", e.Seq, ErrUnauthorised)
		}
	}
	return nil
}

// limit returns the number of entries whose state may be used: all of them, or those before the earliest
// unanchored object.
func (a *anchors) limit(n uint64) uint64 {
	for _, o := range a.open {
		if o.seq < n {
			n = o.seq
		}
	}
	return n
}

// usable checks that ref is a validated position whose state may be used (FR-2, AN-1).
func usable(c *chain, a *anchors, ref LogRef) error {
	if err := c.holds(ref); err != nil {
		return err
	}
	if ref.Seq >= a.limit(c.Len()) {
		return fail("AN-1", ref.Seq, ErrAnchorPending)
	}
	return nil
}

// usableHead returns the last position whose state may be used.
func usableHead(c *chain, a *anchors) LogRef {
	n := a.limit(c.Len())
	if n == 0 {
		return LogRef{}
	}
	return LogRef{Seq: n - 1, Hash: c.hashes[n-1]}
}

// pendingErr returns ErrAnchorPending if an unanchored object exists.
func pendingErr(a *anchors) error {
	if len(a.open) == 0 {
		return nil
	}
	return fail("AN-1", a.limit(^uint64(0)), ErrAnchorPending)
}

// StaleSince returns ErrStaleIdentity if an entry after position since (the position validated before the
// account's rotation, AN-2) was signed with an identity of the account (all) before the current one and no later entry
// with current: that one is the anchor of another own device, which every verifier accepts (AN-1). The caller validates
// the entries.
func StaleSince(entries []*Entry, since uint64, current crypto.Kid, all ...crypto.Kid) error {
	var stale error
	for _, e := range entries {
		if e.Seq <= since {
			continue
		}
		if signedByAny(e, []crypto.Kid{current}) {
			stale = nil
		} else if signedByAny(e, all) {
			stale = fail("AN-2", e.Seq, ErrStaleIdentity)
		}
	}
	return stale
}

func signedByAny(e *Entry, kids []crypto.Kid) bool {
	for _, s := range e.Sigs {
		for _, k := range kids {
			if bytes.Equal(s.Kid[:], k[:]) {
				return true
			}
		}
	}
	return false
}
