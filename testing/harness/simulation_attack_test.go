package harness_test

// The adversaries of the simulation (simulation_test.go): accounts that lost the right to write and go on writing, and
// a server that lies.

import (
	"fmt"
	"slices"

	"pgregory.net/rapid"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// simOI308 exempts one case from P3, and only it: until a head stands at or after the entry that ended an account's
// right to write (04 HD-10), or while the server withholds that head from a reader that has not seen it, heads of that
// account for older positions still count (spec/open-issues.md, OI-308). Remove the constant when OI-308 is done.
const simOI308 = true

// ghostAction lets an account that lost the right to write in a vault write on, with the help of the server, and
// checks that x, which knows of the loss or reads of it in the same sync, does not accept it (P3). It runs on copies.
func (w *sim) ghostAction(rt *rapid.T, x *simDevice) *simOp {
	type pick struct {
		vault logs.ID
		by    *simDevice
		last  uint64 // the last position with the right to write
	}
	var picks []pick
	h := w.past[0]
	for _, v := range x.vaults {
		if !x.e.OwnerAccepted(v) {
			continue
		}
		end := uint64(len(h.log(logs.KindVault, v))) - 1
		for _, y := range w.devices {
			if y.e == nil || y.d.Identity() == nil || y.account == x.account || simRank(h.role(v, y.account, end)) >= simRank(logs.RoleWrite) {
				continue
			}
			for seq := end; seq > 0; seq-- {
				if simRank(h.role(v, y.account, seq-1)) >= simRank(logs.RoleWrite) {
					picks = append(picks, pick{vault: v, by: y, last: seq - 1})
					break
				}
			}
		}
	}
	if len(picks) == 0 {
		return nil
	}
	p := picks[rapid.IntRange(0, len(picks)-1).Draw(rt, "ghost")]
	kind := rapid.SampledFrom([]string{"new position", "old position",
		"old position, closing head withheld"}).Draw(rt, "kind")
	return &simOp{what: fmt.Sprintf("does not accept a head of %s in %s (%s)", p.by.name, w.vaultName(p.vault), kind),
		vault: p.vault, fn: func() error { w.ghost(x, p.by, p.vault, p.last, kind); return nil }}
}

func (w *sim) ghost(x, by *simDevice, v logs.ID, last uint64, kind string) {
	log, chain := w.past[0].log(logs.KindVault, v), w.past[0].chain(v)
	closing := slices.IndexFunc(chain, func(h simHead) bool { return h.head.VaultLog.Seq > last })
	at, pos := len(chain), log[last].Ref()
	exempt := closing < 0
	switch kind {
	case "new position":
		pos, exempt = log[len(log)-1].Ref(), false
	case "old position, closing head withheld":
		if closing >= 0 {
			at = closing
		}
		hs, ok := simHeadOf(x.mark, v)
		exempt = !ok || closing < 0 || hs.Seq < uint64(closing)
	}
	if at == 0 {
		return // nothing to continue
	}
	prev := chain[at-1]
	head := items.Head{V: 1, Vault: items.ID(v), Seq: uint64(at), Prev: &prev.hash,
		VaultLog: items.LogRef{Seq: pos.Seq, Hash: items.Hash(pos.Hash)}, Author: by.e.Author(),
		Items: items.ItemsHash(prev.triples)}
	signed := w.signHead(by, head)
	rec := sync.HeadRecord{Head: signed, Changes: []items.Triple{}}
	served := append(slices.Clone(w.back.Heads(v)[:at]), rec.Encode())

	y, srv := x.copyOver(w.back.Clone())
	srv.Add(harness.Mutation{Name: "ghost", Sel: harness.Sel{Op: harness.OpGetHeads, ID: v},
		Edit: func(_ harness.Call, p *harness.Payload) {
			// The payload starts at the head the client asked for: what it holds already is cut off here too.
			skip := len(w.back.Heads(v)) - len(p.Bytes)
			p.Bytes = served[min(skip, len(served)):]
		}})
	if _, _, err := y.load(); err != nil {
		w.t.Fatalf("a copy of %s does not start: %v", x.name, err)
	}
	err := y.syncVault(v)
	hs, _ := simHeadOf(y.stored(), v)
	forged, derr := items.DecodeSignedHead(signed)
	if derr != nil {
		w.t.Fatalf("the forged head: %v", derr)
	}
	accepted := items.Hash(hs.Hash) == forged.HeadHash
	w.stats[fmt.Sprintf("ghost accepted=%v exempt=%v", accepted, exempt)]++
	if !accepted && err == nil {
		w.t.Fatalf("P3: %s reports no problem with a head of %s (%s)", x.name, by.name, kind)
	}
	if accepted && (!simOI308 || !exempt) {
		w.t.Fatalf("P3: %s accepts a head of %s in %s, who lost the right to write after entry %d (%s)", x.name, by.name,
			w.vaultName(v), last, kind)
	}
}

func (w *sim) signHead(by *simDevice, h items.Head) []byte {
	sig, err := by.d.Identity().Sign("vault-head", simMust(cbor.Marshal(h)))
	if err != nil {
		w.t.Fatalf("signing a forged head: %v", err)
	}
	var wire itemsSigWire
	if err := cbor.Unmarshal(sig.Bytes(), &wire); err != nil {
		w.t.Fatalf("the signature of a forged head: %v", err)
	}
	return simMust(cbor.Marshal(map[string]any{"head": h, "sig": wire}))
}

// lie draws a lie of the server; it holds until the server is honest again or the run ends.
func (w *sim) lie(rt *rapid.T) {
	kind := rapid.SampledFrom([]string{"honest", "honest", "old state", "old logs", "old heads", "branch",
		"edit", "writes dropped"}).Draw(rt, "lie")
	if kind == "honest" {
		w.srv.Reset()
		clear(w.told)
		w.t.Logf("the server is honest")
		return
	}
	x := w.devices[rapid.IntRange(0, len(w.devices)-1).Draw(rt, "victim")]
	// Lies to one device add up. On a branch it sees that branch and nothing else until the server is honest again; its
	// writes can be dropped there too.
	drops := kind == "writes dropped"
	if (w.told[x] == "branch" && !drops) || (kind == "branch" && w.told[x] != "") {
		return
	}
	if !drops {
		w.told[x] = kind
	}
	sel := harness.Sel{Clients: []string{x.name}}
	n := rapid.IntRange(1, 30).Draw(rt, "writes")
	w.t.Logf("the server lies to %s: %s (%d)", x.name, kind, n)
	w.stats["lie: "+kind]++
	switch kind {
	case "old state":
		w.srv.Add(harness.Rollback(sel, w.back, n))
	case "old logs":
		sel.Op = harness.OpGetLog
		sel.Kind = rapid.SampledFrom([]logs.Kind{logs.KindAccount, logs.KindVault, logs.KindOrg}).Draw(rt, "kind")
		w.srv.Add(harness.Rollback(sel, w.back, n))
	case "old heads":
		sel.Op = harness.OpGetHeads
		w.srv.Add(harness.Rollback(sel, w.back, n))
	case "branch":
		w.lasting = true
		if len(w.past) == 1 || n > 15 {
			w.past = append(w.past, newSimHistory(w.back.CloneWithClock(func() uint64 { return w.clock }), w.org.Org))
		}
		w.srv.Add(harness.Fork(sel.Clients, w.past[len(w.past)-1].back))
	case "writes dropped":
		w.lasting = true // later entries and heads can build on what the server has, not on what the device wrote
		sel.Op = rapid.SampledFrom([]harness.Op{harness.OpPutHead, harness.OpAppendLog, harness.OpPutBlob,
			harness.OpPutVaultEnvelope, harness.OpPutEnvelope}).Draw(rt, "op")
		w.srv.Add(harness.DropAll(sel))
	default:
		sel.Op = rapid.SampledFrom([]harness.Op{harness.OpGetLog, harness.OpGetHeads, harness.OpGetBlobs,
			harness.OpGetVaultEnvelopes, harness.OpGetEnvelopes, harness.OpGetGossip}).Draw(rt, "op")
		index := rapid.IntRange(-2, 2).Draw(rt, "index")
		w.srv.Add([]harness.Mutation{harness.DropAll(sel), harness.Swap(sel, index, -1),
			harness.Drop(sel, func(i int, _ []byte) bool { return i == index }),
			harness.Flip(sel, index, n*7, 0x40)}[rapid.IntRange(0, 3).Draw(rt, "edit")])
	}
}

// simMust returns an encoding that cannot fail.
func simMust(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
