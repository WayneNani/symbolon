package logs

import (
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

func seal(t *testing.T, from *crypto.AuthorityKeys, to *crypto.Bundle, ctx []byte, payload any) []byte {
	t.Helper()
	p, err := cbor.Marshal(payload)
	ok0(t, err)
	env, err := crypto.SCSeal(from, to, ctx, p)
	ok0(t, err)
	return env
}

// akAccount: d0 genesis (AK_0 = ak(0)); p1 added by d0 (seq 1); d1 added by p1 (seq 2); rotate by d0 (seq 3,
// AK_1 = ak(1)).
func akAccount(t *testing.T) (*acct, *AccountLog) {
	a := newAcct(t, 100)
	a.addAuthority("p1", AuthorityPasskey, "d0")
	a.addAuthority("d1", AuthorityDevice, "p1")
	return a, a.replay()
}

func TestOpenAK(t *testing.T) {
	a, l := akAccount(t)
	add := a.entries[2].Hash()
	ctx := AKContextBytes(a.id, add, nil)
	d1 := a.keys["d1"]
	env := seal(t, a.keys["p1"], d1.Bundle(), ctx, AKPayload{AK: ak(0)})
	got, h, err := l.OpenAK(d1, add, nil, env)
	ok0(t, err)
	if string(got) != string(ak(0)) || h != nil {
		t.Fatal("ak")
	}
	// Pairing envelope with handover.
	pid := ID{7}
	hov := OptionalRaw([]byte{0xa0})
	env = seal(t, a.keys["p1"], d1.Bundle(), AKContextBytes(a.id, add, &pid), AKPayload{AK: ak(0), Handover: hov})
	_, h, err = l.OpenAK(d1, add, &pid, env)
	ok0(t, err)
	if len(h) != 1 {
		t.Fatal("handover")
	}
	if OptionalRaw(nil) != nil {
		t.Fatal("OptionalRaw(nil)")
	}

	cases := []struct {
		name  string
		entry Hash
		rcpt  *crypto.AuthorityKeys
		env   []byte
		rule  string
	}{
		{"AK-3_unknown_entry", Hash{1}, d1, env, "AK-3"},
		{"AK-3_other_recipient", add, a.keys["p1"], seal(t, a.keys["p1"], a.keys["p1"].Bundle(), ctx, AKPayload{AK: ak(0)}), "AK-3"},
		{"AK-3_genesis", a.entries[0].Hash(), a.keys["d0"], env, "AK-3"},
		{"AK-3_wrong_sender", add, d1, seal(t, a.keys["d0"], d1.Bundle(), ctx, AKPayload{AK: ak(0)}), "AK-3"},
		{"AK-3_wrong_context", add, d1, seal(t, a.keys["p1"], d1.Bundle(), AKContextBytes(a.id, Hash{2}, nil), AKPayload{AK: ak(0)}), "AK-3"},
		{"AK-3_payload", add, d1, seal(t, a.keys["p1"], d1.Bundle(), ctx, badBody), "AK-3"},
		{"AK-3_ak_size", add, d1, seal(t, a.keys["p1"], d1.Bundle(), ctx, AKPayload{AK: []byte{1}}), "AK-3"},
		{"AK-3_handover_without_pairing", add, d1, seal(t, a.keys["p1"], d1.Bundle(), ctx, AKPayload{AK: ak(0), Handover: hov}), "AK-3"},
		{"AK-2_commit", add, d1, seal(t, a.keys["p1"], d1.Bundle(), ctx, AKPayload{AK: ak(9)}), "AK-2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := l.OpenAK(c.rcpt, c.entry, nil, c.env)
			wantRule(t, err, ErrEnvelope, c.rule)
		})
	}

	// Rotation: envelopes for the new epoch go to every active authority except the signer (AL-6).
	a.addAuthority("d2", AuthorityDevice, "d0")
	a.remove("d2", "d0")
	rot := a.rotate("d0")
	l = a.replay()
	rctx := AKContextBytes(a.id, rot.Hash(), nil)
	env = seal(t, a.keys["d0"], d1.Bundle(), rctx, AKPayload{AK: ak(1)})
	_, _, err = l.OpenAK(d1, rot.Hash(), nil, env)
	ok0(t, err)
	// C1: the removed authority gets no envelope for the new epoch.
	envRemoved := seal(t, a.keys["d0"], a.keys["d2"].Bundle(), rctx, AKPayload{AK: ak(1)})
	_, _, err = l.OpenAK(a.keys["d2"], rot.Hash(), nil, envRemoved)
	wantRule(t, err, ErrEnvelope, "AK-3")
	// The signer of the rotate holds the AK locally; an envelope to itself is not bound.
	envSelf := seal(t, a.keys["d0"], a.keys["d0"].Bundle(), rctx, AKPayload{AK: ak(1)})
	_, _, err = l.OpenAK(a.keys["d0"], rot.Hash(), nil, envSelf)
	wantRule(t, err, ErrEnvelope, "AK-3")
	// C1: an AK whose commit differs.
	_, _, err = l.OpenAK(d1, rot.Hash(), nil, seal(t, a.keys["d0"], d1.Bundle(), rctx, AKPayload{AK: ak(0)}))
	wantRule(t, err, ErrEnvelope, "AK-2")
}

func TestLatestAKDelivery(t *testing.T) {
	a, l := akAccount(t)
	if _, ok := l.LatestAKDelivery(a.keys["d0"].Kid()); ok {
		t.Fatal("genesis authority has no delivery")
	}
	if _, ok := l.LatestAKDelivery(key(999).Kid()); ok {
		t.Fatal("unknown authority")
	}
	dl, ok := l.LatestAKDelivery(a.keys["d1"].Kid())
	if !ok || dl.Entry.Seq != 2 || dl.Sender.ID != a.ids["p1"] || dl.Epoch != 0 {
		t.Fatalf("d1 delivery %+v", dl)
	}
	a.addAuthority("d2", AuthorityDevice, "d0")
	a.remove("d2", "d0")
	a.rotate("d1") // seq 5, signed by d1
	a.rotate("d0") // seq 6, signed by d0
	l = a.replay()
	dl, _ = l.LatestAKDelivery(a.keys["d0"].Kid())
	if dl.Entry.Seq != 6-1 { // d0 signed seq 6 itself; newest delivery is the rotate by d1
		t.Fatalf("d0 delivery %+v", dl)
	}
	dl, _ = l.LatestAKDelivery(a.keys["d1"].Kid())
	if dl.Entry.Seq != 6 || dl.Epoch != 2 {
		t.Fatalf("d1 delivery %+v", dl)
	}
	// An authority added after all rotations: its add-authority.
	a.addAuthority("d3", AuthorityDevice, "d1")
	l = a.replay()
	dl, _ = l.LatestAKDelivery(a.keys["d3"].Kid())
	if dl.Entry.Seq != 7 {
		t.Fatalf("d3 delivery %+v", dl)
	}
}
