package emergency

import (
	"bytes"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

func trusteesOf(s *scene) []Trustee {
	var ts []Trustee
	for _, tr := range s.trustees {
		ts = append(ts, Trustee{Ref: tr.ref(), Identity: tr.d.Identity().Bundle()})
	}
	return ts
}

func TestSealShares(t *testing.T) {
	s := newScene(t, 2, 3)
	l := s.owner.log(t)
	if len(s.shares) != 3 {
		t.Fatal("share count")
	}
	for i, se := range s.shares {
		if se.Index != uint64(i+1) || se.Trustee != s.trustees[i].ref() {
			t.Fatalf("share %d: index %d", i, se.Index)
		}
	}
	ts := trusteesOf(s)
	_, err := SealShares(s.owner.d.Identity(), l, logs.ID{9}, s.secret, ts)
	is(t, err, ErrSetup)
	_, err = SealShares(s.owner.d.Identity(), l, s.owner.d.Authority(), s.secret, ts)
	is(t, err, ErrSetup) // a device, not an emergency authority
	_, err = SealShares(s.trustees[0].d.Identity(), l, s.id, s.secret, ts)
	is(t, err, ErrState) // not the owner's identity
	_, err = SealShares(s.owner.d.Identity(), l, s.id, s.secret, ts[:2])
	is(t, err, ErrState)
	_, err = SealShares(s.owner.d.Identity(), l, s.id, s.secret, []Trustee{ts[1], ts[0], ts[2]})
	is(t, err, ErrState)
	_, err = SealShares(s.owner.d.Identity(), l, s.id, s.secret[:16], ts)
	is(t, err, ErrState)
	// every pair of shares reconstructs S
	sh := []Share{s.share(t, 0), s.share(t, 1), s.share(t, 2)}
	r, _ := s.request(t, 0)
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}, {2, 0}} {
		got, err := Combine(l, r, []Share{sh[pair[0]], sh[pair[1]]})
		ok(t, err)
		if !bytes.Equal(got, s.secret) {
			t.Fatal("wrong secret")
		}
	}
	s.owner.veto(t, s.id)
	_, err = SealShares(s.owner.d.Identity(), s.owner.log(t), s.id, s.secret, ts)
	is(t, err, ErrVetoed)
}

func TestOpenShare(t *testing.T) {
	s := newScene(t, 2, 3)
	l := s.owner.log(t)
	outsider := newParty(t)
	_, err := OpenShare(outsider.ids(), l, s.id, outsider.ref(), s.shares[0].Envelope)
	is(t, err, ErrNotTrustee)
	_, err = OpenShare(s.trustees[0].ids(), l, logs.ID{9}, s.trustees[0].ref(), s.shares[0].Envelope)
	is(t, err, ErrSetup)
	// another trustee's envelope (other index, other recipient)
	_, err = OpenShare(s.trustees[0].ids(), l, s.id, s.trustees[0].ref(), s.shares[1].Envelope)
	is(t, err, ErrEnvelope)
	// a superseded identity first in the list: the envelope opens with the one it names
	ids := append([]*crypto.AuthorityKeys{outsider.d.Identity()}, s.trustees[0].ids()...)
	sh, err := OpenShare(ids, l, s.id, s.trustees[0].ref(), s.shares[0].Envelope)
	ok(t, err)
	if sh.Index != 1 || len(sh.Y) != SecretSize {
		t.Fatal("share")
	}
	// a share envelope sealed by someone other than the owner's identity at the entry (EA-8)
	a, _ := l.Authority(s.id)
	ctx := mustCBOR(shareCtx{Op: opShare, Account: l.Account(), Authority: s.id, Entry: a.AddedEntry, Index: 1})
	forged, _ := crypto.SCSeal(outsider.d.Identity(), s.trustees[0].d.Identity().Bundle(), ctx, mustCBOR(payload{Share: sh.Y}))
	_, err = OpenShare(s.trustees[0].ids(), l, s.id, s.trustees[0].ref(), forged)
	is(t, err, ErrEnvelope)
	// payloads that do not decode or have the wrong size
	for _, pl := range [][]byte{{0xff}, mustCBOR(payload{Share: make([]byte, SecretSize-1)})} {
		env, _ := crypto.SCSeal(s.owner.d.Identity(), s.trustees[0].d.Identity().Bundle(), ctx, pl)
		_, err = OpenShare(s.trustees[0].ids(), l, s.id, s.trustees[0].ref(), env)
		is(t, err, ErrEnvelope)
	}
}

func TestRequest(t *testing.T) {
	s := newScene(t, 2, 3)
	l := s.owner.log(t)
	r, wire := s.request(t, 0)
	req0 := s.trustees[0].log(t)
	got, err := VerifyRequest(wire, l, req0)
	ok(t, err)
	if got.Hash() != r.Hash() || r.Requester != s.trustees[0].ref() {
		t.Fatal("request differs")
	}
	outsider := newParty(t)
	_, _, err = NewRequest(outsider.d.Identity(), outsider.ref(), outsider.d.Log().Head(), l, s.id, 1)
	is(t, err, ErrNotTrustee)
	_, _, err = NewRequest(outsider.d.Identity(), outsider.ref(), outsider.d.Log().Head(), l, logs.ID{9}, 1)
	is(t, err, ErrSetup)

	// a forged trustee: an outsider signs a request in its own name (EA-12)
	fr := *r
	fr.Requester, fr.Ref = outsider.ref(), outsider.d.Log().Head()
	forged := sign(t, outsider.d.Identity(), &fr)
	_, err = VerifyRequest(forged, l, outsider.log(t))
	is(t, err, ErrNotTrustee)
	// the server signs in a listed trustee's name with another key
	_, err = VerifyRequest(sign(t, outsider.d.Identity(), r), l, req0)
	is(t, err, ErrRequest)
	// the requester's log is not the named one, or does not contain ref
	_, err = VerifyRequest(wire, l, s.trustees[1].log(t))
	is(t, err, ErrRequest)
	far := *r
	far.Ref = logs.LogRef{Seq: 99}
	_, err = VerifyRequest(sign(t, s.trustees[0].d.Identity(), &far), l, req0)
	is(t, err, ErrRequest)
	// other owner, other entry
	other := *r
	other.Account = logs.ID{7}
	_, err = VerifyRequest(sign(t, s.trustees[0].d.Identity(), &other), l, req0)
	is(t, err, ErrRequest)
	ent := *r
	ent.Entry = logs.Hash{7}
	_, err = VerifyRequest(sign(t, s.trustees[0].d.Identity(), &ent), l, req0)
	is(t, err, ErrRequest)
	// malformed wires
	_, err = VerifyRequest(make([]byte, MaxRequestSize+1), l, req0)
	is(t, err, ErrRequest)
	for _, w := range [][]byte{{0xff}, mustCBOR(requestWire{Request: []byte{0xff}, Sig: []byte{1}})} {
		_, err = ParseRequest(w)
		is(t, err, ErrRequest)
	}
	v2 := *r
	v2.V = 2
	_, err = ParseRequest(sign(t, s.trustees[0].d.Identity(), &v2))
	is(t, err, ErrRequest)
	_, err = ParseRequest(mustCBOR(requestWire{Request: mustCBOR(r), Sig: []byte{1}}))
	is(t, err, ErrRequest)
	// after the veto the request names a removed authority
	s.owner.veto(t, s.id)
	_, err = VerifyRequest(wire, s.owner.log(t), req0)
	is(t, err, ErrVetoed)
	_, err = VerifyOwnRequest(wire, s.owner.log(t), req0)
	is(t, err, ErrVetoed)
}

// TestRequestSuperseded: the requester rotated after it signed (EA-30). Another verifier refuses the request (a
// leaked old identity key must not request in the trustee's name); the requester's own client still accepts its
// request, and a request signed by the new identity at the new position verifies.
func TestRequestSuperseded(t *testing.T) {
	s := newScene(t, 2, 3)
	l := s.owner.log(t)
	r, wire := s.request(t, 0)
	_, err := VerifyOwnRequest(wire, l, s.trustees[0].log(t))
	ok(t, err)
	s.trustees[0].rotate(t, logs.ReasonScheduled)
	req0 := s.trustees[0].log(t)
	_, err = VerifyRequest(wire, l, req0)
	is(t, err, ErrSuperseded)
	got, err := VerifyOwnRequest(wire, l, req0)
	ok(t, err)
	if got.Hash() != r.Hash() {
		t.Fatal("own request differs")
	}
	// the own variant checks EA-12 like VerifyRequest
	_, err = VerifyOwnRequest(sign(t, s.trustees[1].d.Identity(), r), l, req0)
	is(t, err, ErrRequest)
	_, err = VerifyOwnRequest(wire[:3], l, req0)
	is(t, err, ErrRequest)
	_, cur := s.request(t, 0)
	_, err = VerifyRequest(cur, l, req0)
	ok(t, err)
}

// sign builds a request wire for r signed by identity (for forgeries).
func sign(t *testing.T, identity *crypto.AuthorityKeys, r *Request) []byte {
	t.Helper()
	sig, err := identity.Sign(labelRequest, mustCBOR(r))
	ok(t, err)
	b, err := cbor.Marshal(requestWire{Request: mustCBOR(r), Sig: sig.Bytes()})
	ok(t, err)
	return b
}

func TestMayRelease(t *testing.T) {
	s := newScene(t, 2, 3)
	l := s.owner.log(t)
	r, _ := s.request(t, 0)
	const seen = 1_800_000_000
	at, err := ReleaseTime(l, r, seen)
	ok(t, err)
	if at != seen+logs.MinEmergencyWait {
		t.Fatal("release time")
	}
	me := s.trustees[1].ref()
	is(t, MayRelease(l, r, me, seen, at-1), ErrWaiting)
	ok(t, MayRelease(l, r, me, seen, at))
	// the release window on the own clock (EA-31)
	ok(t, MayRelease(l, r, me, seen, at+ReleaseWindow-1))
	is(t, MayRelease(l, r, me, seen, at+ReleaseWindow), ErrExpired)
	is(t, MayRelease(l, r, me, seen, at+ReleaseWindow+1), ErrExpired)
	is(t, MayRelease(l, r, s.trustees[0].ref(), seen, at), ErrNotTrustee) // the requester itself
	is(t, MayRelease(l, r, newParty(t).ref(), seen, at), ErrNotTrustee)
	s.owner.veto(t, s.id)
	is(t, MayRelease(s.owner.log(t), r, me, seen, at), ErrVetoed)
}

func TestReleaseAndCombine(t *testing.T) {
	s := newScene(t, 2, 3)
	l := s.owner.log(t)
	r, _ := s.request(t, 0)
	own := s.share(t, 0)
	rel := SealRelease(s.trustees[1].d.Identity(), r, s.share(t, 1), s.trustees[0].d.Identity().Bundle())
	sender := []*crypto.Bundle{s.trustees[1].d.Identity().Bundle()}
	_, err := OpenRelease(s.trustees[0].ids(), r, 3, sender, rel)
	is(t, err, ErrEnvelope) // index other than the one sealed
	_, err = OpenRelease(s.trustees[0].ids(), r, 2, []*crypto.Bundle{s.trustees[2].d.Identity().Bundle()}, rel)
	is(t, err, ErrEnvelope) // another sender
	_, err = OpenRelease(s.trustees[2].ids(), r, 2, sender, rel)
	is(t, err, ErrEnvelope) // another recipient
	_, err = OpenRelease(s.trustees[0].ids(), r, 2, nil, rel)
	is(t, err, ErrEnvelope) // no sender identity
	// another request of the same requester for the same authority (a fresh nonce): the release is bound to
	// request_hash, so a release given for an old request cannot be replayed into a new one (12 §4, EA-19)
	r2, _ := s.request(t, 0)
	if r2.Hash() == r.Hash() || r.Hash() == (logs.Hash{}) {
		t.Fatal("request_hash does not identify the request")
	}
	_, err = OpenRelease(s.trustees[0].ids(), r2, 2, sender, rel)
	is(t, err, ErrEnvelope)
	got, err := OpenRelease(s.trustees[0].ids(), r, 2, sender, rel)
	ok(t, err)
	// both sides rotated after the release: the release opens with the requester's superseded identity and the
	// trustee's superseded identity among the candidates (EA-24)
	oldReq, oldTrustee := s.trustees[0].d.Identity(), s.trustees[1].d.Identity().Bundle()
	s.trustees[0].rotate(t, logs.ReasonScheduled)
	s.trustees[1].rotate(t, logs.ReasonScheduled)
	late, err := OpenRelease([]*crypto.AuthorityKeys{s.trustees[0].d.Identity(), oldReq}, r, 2,
		[]*crypto.Bundle{s.trustees[1].d.Identity().Bundle(), oldTrustee}, rel)
	ok(t, err)
	if !bytes.Equal(late.Y, got.Y) {
		t.Fatal("late open differs")
	}
	secret, err := Combine(l, r, []Share{own, got})
	ok(t, err)
	if !bytes.Equal(secret, s.secret) {
		t.Fatal("wrong secret")
	}
	bad := Share{Index: 2, Y: append(crypto.Secret{}, got.Y...)}
	bad.Y[0] ^= 1
	cases := map[string][]Share{
		"k-1 shares":   {own},
		"index beyond": {own, {Index: 4, Y: got.Y}},
		"short share":  {own, {Index: 2, Y: got.Y[:31]}},
		"duplicate":    {own, own},
		"index zero":   {own, {Index: 0, Y: got.Y}},
		"wrong share":  {own, bad},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Combine(l, r, c)
			is(t, err, ErrShares)
		})
	}
	s.owner.veto(t, s.id)
	_, err = Combine(s.owner.log(t), r, []Share{own, got})
	is(t, err, ErrVetoed)
	_, err = ReleaseTime(s.owner.log(t), r, 0)
	is(t, err, ErrVetoed)
}

// TestCombineSubsets (EA-24): wrong, duplicate and unusable shares do not stop the combination while k correct
// shares with distinct indices are among them; the first share of an index counts.
func TestCombineSubsets(t *testing.T) {
	s := newScene(t, 3, 5)
	l := s.owner.log(t)
	r, _ := s.request(t, 0)
	sh := make([]Share, 5)
	for i := range sh {
		sh[i] = s.share(t, i)
	}
	wrong := func(x Share) Share {
		y := append(crypto.Secret{}, x.Y...)
		y[3] ^= 0x40
		return Share{Index: x.Index, Y: y}
	}
	cases := map[string][]Share{
		"wrong share first":        {sh[0], wrong(sh[1]), sh[2], sh[3]},
		"two wrong, three good":    {wrong(sh[0]), sh[1], wrong(sh[2]), sh[3], sh[4]},
		"duplicates and unusable":  {sh[0], sh[0], {Index: 0, Y: sh[1].Y}, {Index: 6, Y: sh[1].Y}, {Index: 2, Y: sh[1].Y[:31]}, sh[0], sh[2], sh[2], sh[4]},
		"wrong share at the end":   {sh[0], sh[1], sh[2], wrong(sh[3])},
		"good shares in any order": {sh[4], sh[2], sh[0]},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Combine(l, r, c)
			ok(t, err)
			if !bytes.Equal(got, s.secret) {
				t.Fatal("wrong secret")
			}
		})
	}
	fail := map[string][]Share{
		"k-1 good and a wrong one":       {sh[0], sh[1], wrong(sh[2])},
		"k-1 good and duplicates":        {sh[0], sh[1], sh[1], sh[0]},
		"first share of the index wrong": {sh[0], sh[1], wrong(sh[2]), sh[2]},
	}
	for name, c := range fail {
		t.Run(name, func(t *testing.T) {
			_, err := Combine(l, r, c)
			is(t, err, ErrShares)
		})
	}
}

func TestErrorAndInvariant(t *testing.T) {
	if ErrShares.Error() != string(ErrShares) {
		t.Fatal("Error()")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("must did not panic")
		}
	}()
	must(0, ErrState)
}

// TestMutationGuards holds the attack inputs that only the targeted checks catch (docs/engineering.md 9).
func TestMutationGuards(t *testing.T) {
	s := newScene(t, 2, 3)
	l := s.owner.log(t)
	r, wire := s.request(t, 0)
	own, other := s.share(t, 0), s.share(t, 1)

	// more than k shares: the first k are used
	got, err := Combine(l, r, []Share{own, other, s.share(t, 2)})
	ok(t, err)
	if !bytes.Equal(got, s.secret) {
		t.Fatal("wrong secret")
	}
	// an index beyond n that truncates to a valid byte (258 → 2) is refused
	_, err = Combine(l, r, []Share{own, {Index: 258, Y: other.Y}})
	is(t, err, ErrShares)
	// two equally short shares would combine to a secret too short to derive keys
	_, err = Combine(l, r, []Share{{Index: 1, Y: own.Y[:8]}, {Index: 2, Y: other.Y[:8]}})
	is(t, err, ErrShares)

	// more trustees than the record lists
	ts := append(trusteesOf(s), trusteesOf(s)[0])
	_, err = SealShares(s.owner.d.Identity(), l, s.id, s.secret, ts)
	is(t, err, ErrState)

	// after the waiting period, not only at its end
	at, _ := ReleaseTime(l, r, 100)
	ok(t, MayRelease(l, r, s.trustees[1].ref(), 100, at+1))

	// a request in trustee 0's name signed by trustee 1 at its own position, checked against trustee 1's log
	fr := *r
	fr.Ref = s.trustees[1].d.Log().Head()
	_, err = VerifyRequest(sign(t, s.trustees[1].d.Identity(), &fr), l, s.trustees[1].log(t))
	is(t, err, ErrRequest)

	// trailing bytes after the outer wire, the inner request and a share payload
	_, err = ParseRequest(append(bytes.Clone(wire), 0x00))
	is(t, err, ErrRequest)
	var w requestWire
	ok(t, cbor.Unmarshal(wire, &w))
	_, err = ParseRequest(mustCBOR(requestWire{Request: append(w.Request, 0x00), Sig: w.Sig}))
	is(t, err, ErrRequest)
	_, err = decodeShare(append(mustCBOR(payload{Share: make([]byte, SecretSize)}), 0x00))
	is(t, err, ErrEnvelope)
	// non-canonical encodings of valid values: core/cbor decodes them completely before it compares the
	// re-encoding, so only the error checks refuse them (the outer map with its keys out of order, the version
	// as a two-byte integer, the share's length as a two-byte length)
	unordered := slices.Concat([]byte{0xa2}, mustCBOR("request"), mustCBOR(w.Request), mustCBOR("sig"), mustCBOR(w.Sig))
	_, err = ParseRequest(unordered)
	is(t, err, ErrRequest)
	longV := bytes.Replace(w.Request, []byte{0x61, 'v', 0x01}, []byte{0x61, 'v', 0x18, 0x01}, 1)
	if bytes.Equal(longV, w.Request) {
		t.Fatal("version not found")
	}
	_, err = ParseRequest(mustCBOR(requestWire{Request: longV, Sig: w.Sig}))
	is(t, err, ErrRequest)
	longLen := slices.Concat([]byte{0xa1}, mustCBOR("share"), []byte{0x59, 0x00, SecretSize}, make([]byte, SecretSize))
	_, err = decodeShare(longLen)
	is(t, err, ErrEnvelope)

	// the size limit is checked before decoding (no allocation for an oversized wire); a wire of exactly the
	// limit reaches the decoder
	big := make([]byte, MaxRequestSize+1)
	if n := testing.AllocsPerRun(10, func() { _, _ = ParseRequest(big) }); n != 0 {
		t.Fatalf("oversized wire allocated %v times", n)
	}
	exact := append(bytes.Clone(wire), make([]byte, MaxRequestSize-len(wire))...)
	if n := testing.AllocsPerRun(10, func() { _, _ = ParseRequest(exact) }); n == 0 {
		t.Fatal("a wire of exactly the limit did not reach the decoder")
	}
}
