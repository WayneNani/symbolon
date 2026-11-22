package sync

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Tests that pin exact boundaries and loop control (mutation testing). Equivalent mutants are listed in
// docs/mutation-equivalents.md.

func TestShortBoundary(t *testing.T) {
	hwm := LogRef{Seq: 5, Hash: Hash{1}}
	if !short(5, hwm) || short(6, hwm) || short(0, LogRef{}) {
		t.Fatal("short")
	}
}

func TestRendezvousExactLimits(t *testing.T) {
	sized := func(v func(n int) any, max int) []byte {
		base := max / 2 // same length-header size as the final length
		n := base + max - len(must(cbor.Marshal(v(base))))
		b := must(cbor.Marshal(v(n)))
		if len(b) != max {
			t.Fatal("size", len(b))
		}
		return b
	}
	req := sized(func(n int) any { return rendezvousRequest{Msg: make([]byte, n), MAC: []byte{}} }, MaxRendezvousRequest)
	if _, err := decodeRequest(req); err != nil {
		t.Fatal("request of MaxRendezvousRequest", err)
	}
	resp := sized(func(n int) any { return rendezvousResponse{Envelope: make([]byte, n), MAC: []byte{}} },
		MaxRendezvousResponse)
	if _, err := decodeResponse(resp); err != nil {
		t.Fatal("response of MaxRendezvousResponse", err)
	}
}

// TestMergeVisitsAll: every element of a handover list is merged, also after a new or conflicting one (HO-2, HO-3).
func TestMergeVisitsAll(t *testing.T) {
	ref := func(b byte) logs.AccountRef { return logs.AccountRef{Account: ID{b}, Genesis: crypto.Kid{b}} }
	w := &ClientState{Peers: []Pin{{Account: ref(2), State: PinTOFU, Since: 5}, {Account: ref(3), State: PinTOFU,
		Since: 5}}}
	other := ref(2)
	other.Genesis = crypto.Kid{9}
	conflicts, err := mergePins(w, []Pin{{Account: ref(1), State: PinTOFU, Since: 1}, {Account: other},
		{Account: ref(3), State: PinVerified, Since: 2}})
	if err != nil || !slices.Equal(conflicts, []ID{{2}}) {
		t.Fatal("pins", conflicts, err)
	}
	if len(w.Peers) != 3 || w.Peers[2].State != PinVerified || w.Peers[2].Since != 2 {
		t.Fatal("pins merged", w.Peers)
	}
	org := func(b byte) logs.OrgRef { return logs.OrgRef{Org: ID{b}, Genesis: Hash{b}} }
	w.Orgs = []OrgPin{{Org: org(2), State: PinTOFU, Since: 5}, {Org: org(3), State: PinTOFU, Since: 5}}
	otherOrg := org(2)
	otherOrg.Genesis = Hash{9}
	oc := mergeOrgs(w, []OrgPin{{Org: org(1), State: PinTOFU}, {Org: otherOrg}, {Org: org(3), State: PinVerified,
		Since: 2}})
	if !slices.Equal(oc, []ID{{2}}) || len(w.Orgs) != 3 || w.Orgs[2].State != PinVerified || w.Orgs[2].Since != 2 {
		t.Fatal("orgs", oc, w.Orgs)
	}
	w.Machines = []MachinePin{{Machine: ID{2}, Kid: crypto.Kid{2}}, {Machine: ID{3}, Kid: crypto.Kid{3}}}
	mc := mergeMachines(w, []MachinePin{{Machine: ID{1}}, {Machine: ID{2}, Kid: crypto.Kid{9}},
		{Machine: ID{3}, Kid: crypto.Kid{8}}})
	if !slices.Equal(mc, []ID{{2}, {3}}) || len(w.Machines) != 3 {
		t.Fatal("machines", mc, w.Machines)
	}
}
