package sync_test

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

func TestMergeHandover(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.write(logs.NewID(), login("a"))
	y := x.pair("phone")
	if y.e.State().Heads[0].Hash != x.e.State().Heads[0].Hash {
		t.Fatal("the handover did not bring the head")
	}
	_, err := y.e.MergeHandover(w.ctx, []byte{0xff})
	want(t, err, sync.ErrMalformed)
	h, err := sync.DecodeHandover(x.e.Handover())
	ok(t, err)

	// A handover demanding a newer format version (HO-3, CS-1).
	nv := *h
	nv.MinVersion = logs.Version + 1
	_, err = y.e.MergeHandover(w.ctx, nv.Encode())
	want(t, err, logs.ErrUnsupportedVersion)
	// A head position the server does not serve (HO-1).
	rb := *h
	rb.Logs.Account.Seq += 3
	_, err = y.e.MergeHandover(w.ctx, rb.Encode())
	want(t, err, sync.ErrRollback)

	v := func(n uint64) *uint64 { return &n }
	merge := func(in sync.Handover) ([]logs.ID, error) { return y.e.MergeHandover(w.ctx, in.Encode()) }
	acctA, acctB := logs.ID{0xa}, logs.ID{0xb}
	pinA := sync.Pin{Account: logs.AccountRef{Account: acctA, Genesis: crypto.Kid{1}}, State: sync.PinTOFU, Since: 50,
		Seen: logs.LogRef{Seq: 3, Hash: logs.Hash{3}}}
	orgA := sync.OrgPin{Org: logs.OrgRef{Org: acctA, Genesis: logs.Hash{1}}, State: sync.PinTOFU, Since: 50}
	mA := sync.MachinePin{Machine: acctA, Kid: crypto.Kid{1}, Verified: 5}
	hwmA := sync.LogHWM{ID: acctA, HWM: logs.LogRef{Seq: 2, Hash: logs.Hash{2}}}
	conflicts, err := merge(sync.Handover{Logs: sync.Logs{Orgs: []sync.LogHWM{hwmA}}, Peers: []sync.Pin{pinA},
		Orgs: []sync.OrgPin{orgA}, Machines: []sync.MachinePin{mA}})
	ok(t, err)
	if len(conflicts) != 0 {
		t.Fatal(conflicts)
	}
	// Merging: verified wins, earlier since, higher seen; higher org-log mark; conflicting keys are reported.
	pinV := pinA
	pinV.State, pinV.Since, pinV.Verified, pinV.Seen = sync.PinVerified, 40, v(60), logs.LogRef{Seq: 4, Hash: logs.Hash{4}}
	orgV := orgA
	orgV.State, orgV.Since = sync.PinVerified, 40
	pinB := sync.Pin{Account: logs.AccountRef{Account: acctB, Genesis: crypto.Kid{2}}, State: sync.PinTOFU}
	conflicts, err = merge(sync.Handover{Logs: sync.Logs{Orgs: []sync.LogHWM{{ID: acctA, HWM: logs.LogRef{Seq: 5, Hash: logs.Hash{5}}}}},
		Peers: []sync.Pin{pinV, pinB}, Orgs: []sync.OrgPin{orgV}, Machines: []sync.MachinePin{mA}})
	ok(t, err)
	if len(conflicts) != 0 {
		t.Fatal(conflicts)
	}
	st := y.e.State()
	p := st.Peers[0]
	if p.State != sync.PinVerified || p.Since != 40 || *p.Verified != 60 || p.Seen.Seq != 4 || len(st.Peers) != 2 {
		t.Fatalf("merged pin %+v", st.Peers)
	}
	if st.Orgs[0].State != sync.PinVerified || st.Orgs[0].Since != 40 || st.Logs.Orgs[0].HWM.Seq != 5 {
		t.Fatalf("merged org %+v %+v", st.Orgs, st.Logs.Orgs)
	}
	// Lower and equal positions, tofu over verified, an earlier verification time.
	pinT := pinA
	pinT.Verified = v(55)
	pinT.State = sync.PinVerified
	orgT := orgA
	orgT.Since = 90
	_, err = merge(sync.Handover{Logs: sync.Logs{Orgs: []sync.LogHWM{hwmA}}, Peers: []sync.Pin{pinT}, Orgs: []sync.OrgPin{orgT}})
	ok(t, err)
	st = y.e.State()
	if *st.Peers[0].Verified != 55 || st.Peers[0].Seen.Seq != 4 || st.Logs.Orgs[0].HWM.Seq != 5 || st.Orgs[0].Since != 40 {
		t.Fatalf("lower positions %+v", st.Peers[0])
	}
	_, err = merge(sync.Handover{Logs: sync.Logs{Orgs: []sync.LogHWM{{ID: acctA, HWM: logs.LogRef{Seq: 5, Hash: logs.Hash{5}}}}},
		Peers: []sync.Pin{pinA}})
	ok(t, err)
	if y.e.State().Peers[0].State != sync.PinVerified {
		t.Fatal("tofu overrode verified")
	}
	// Conflicts.
	pinC := pinA
	pinC.Account.Genesis = crypto.Kid{9}
	orgC := orgA
	orgC.Org.Genesis = logs.Hash{9}
	mC := mA
	mC.Kid = crypto.Kid{9}
	conflicts, err = merge(sync.Handover{Peers: []sync.Pin{pinC}, Orgs: []sync.OrgPin{orgC}, Machines: []sync.MachinePin{mC}})
	ok(t, err)
	if len(conflicts) != 3 {
		t.Fatalf("conflicts %v", conflicts)
	}
	// Forks: equal seqs with other hashes.
	_, err = merge(sync.Handover{Logs: sync.Logs{Orgs: []sync.LogHWM{{ID: acctA, HWM: logs.LogRef{Seq: 5, Hash: logs.Hash{6}}}}}})
	want(t, err, sync.ErrFork)
	pinF := pinV
	pinF.Seen.Hash = logs.Hash{7}
	_, err = merge(sync.Handover{Peers: []sync.Pin{pinF}})
	want(t, err, sync.ErrFork)
	// A pin without verification time merged into one without either.
	pinN := sync.Pin{Account: logs.AccountRef{Account: acctB, Genesis: crypto.Kid{2}}, State: sync.PinVerified, Verified: v(1)}
	_, err = merge(sync.Handover{Peers: []sync.Pin{pinN}})
	ok(t, err)
	pinN.Verified = nil
	_, err = merge(sync.Handover{Peers: []sync.Pin{pinN}})
	ok(t, err)
}

// TestPinMachine (MK-2, MA-1): a compared fingerprint is pinned and persisted; another kid for the same machine is a
// key change and does not replace the pin; the pin travels in the handover.
func TestPinMachine(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	m := logs.NewID()
	if _, ok := x.e.MachinePin(m); ok {
		t.Fatal("pin before the comparison")
	}
	ok(t, x.e.PinMachine(m, crypto.Kid{1}))
	ok(t, x.e.PinMachine(m, crypto.Kid{1}))
	want(t, x.e.PinMachine(m, crypto.Kid{2}), crypto.ErrKeyChanged)
	x.reopen()
	p, found := x.e.MachinePin(m)
	if !found || p.Kid != (crypto.Kid{1}) || p.Verified != w.clock {
		t.Fatalf("pin %+v", p)
	}
	e, err := x.open(func(c *sync.Config) { c.Store = failingStore{Store: sync.NewMemStore(), save: errBoom} })
	ok(t, err)
	want(t, e.PinMachine(logs.NewID(), crypto.Kid{3}), errBoom)
	y := x.pair("phone")
	if _, found := y.e.MachinePin(m); !found {
		t.Fatal("pin not handed over")
	}
}

// TestHandoverPeerFork (07 HO-1, 03 FR-12): the log of a contact that forked against the giver's pin stops the vaults that
// reference it, not the pairing; the new device keeps the giver's pin and reports the fork itself.
func TestHandoverPeerFork(t *testing.T) {
	w, x, _, z, v, onA, _ := peerForked(t, false)
	pin, _ := z.e.Pin(acct(x))
	tablet := z.pair("tablet")
	if got, _ := tablet.e.Pin(acct(x)); got != pin || got.Seen != onA[len(onA)-1].Ref() {
		t.Fatalf("pin %+v, the giver's %+v", got, pin)
	}
	if got := tablet.e.Uncompared(); !slices.Equal(got, []logs.ID{v.id}) {
		t.Fatalf("left out: %v", got)
	}
	err := tablet.e.SyncVaultLog(w.ctx, v.id)
	want(t, err, sync.ErrRollback)
}
