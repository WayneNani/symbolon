package harness_test

// The rules about entries that name a head (04 HD-11, 03 VL-11, AN-4) in the simulation (simulation_test.go). Accounts
// lose the right to write, give it up and are released, and a server that holds the keys of one of them shows a device
// made-up chains together with the whole vault log or only the beginning of it. What the device accepts is compared with
// the wording of the rules (unlawful), with every head and every entry at hand. The experiments run on copies: the
// world itself goes on with an honest server.

import (
	"errors"
	"fmt"
	"math"
	"slices"

	"pgregory.net/rapid"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// What a device did with a made-up chain. The runs must have both (simCheck).
const (
	simStopped = "made up: stops at an entry (HD-11)"
	simLawful  = "made up: lawful"
)

// simSigner is an identity of an account with the position of the account log that it names.
type simSigner struct {
	account logs.ID
	keys    *crypto.AuthorityKeys
	author  items.Author
}

// signers returns the identities that a colluding server has of the account of y: the current one and those that y
// replaced.
func (w *sim) signers(y *simDevice) []simSigner {
	return append(slices.Clone(w.former[y.account]), simSigner{account: y.account, keys: y.d.Identity(), author: y.e.Author()})
}

// simBound returns the head that an entry names; ok is false for an entry that has no such field (03 VL-11).
func simBound(e *logs.Entry) (h logs.HeadBinding, ok bool) {
	switch e.Type {
	case logs.TypeRevoke:
		return simBody[logs.RevokeBody](e).Head, true
	case logs.TypeRotate:
		return simBody[logs.VaultRotateBody](e).Head, true
	case logs.TypeSetRole:
		b := simBody[logs.VaultSetRoleBody](e)
		return b.Head, b.Role == logs.RoleRead
	case logs.TypeAnchor:
		b := simBody[logs.VaultAnchorBody](e)
		return b.Head, len(b.Release) > 0
	default:
		return logs.HeadBinding{}, false
	}
}

// unlawful says which rule a chain breaks for somebody who knows the entries of a vault log ("" for none): the author of
// each head may write at the position it names (HD-3), positions never go back (HD-4), and for every entry that names a
// head, no head for an earlier position follows the named one (HD-11 a), the named one stands in its place (b), and the
// chain reaches it (c).
func (h *simHistory) unlawful(v logs.ID, chain []simHead, entries int) string {
	last := uint64(0)
	for i, c := range chain {
		at := c.head.VaultLog.Seq
		if at >= uint64(entries) || simRank(h.role(v, logs.ID(c.head.Author.Account), at)) < simRank(logs.RoleWrite) {
			return fmt.Sprintf("HD-3: the author of head %d may not write at entry %d", i, at)
		}
		if at < last {
			return fmt.Sprintf("HD-4: head %d goes back to entry %d", i, at)
		}
		last = at
	}
	for _, e := range h.log(logs.KindVault, v)[:entries] {
		bound, ok := simBound(e)
		if !ok {
			continue
		}
		named := -1
		if ref, some := bound.Head(); some {
			named = int(ref.Seq)
			if named >= len(chain) {
				return fmt.Sprintf("HD-11 c: the chain ends before head %d, which entry %d names", named, e.Seq)
			}
			if logs.Hash(chain[named].hash) != ref.Hash {
				return fmt.Sprintf("HD-11 b: another head %d than entry %d names", named, e.Seq)
			}
		}
		for i, c := range chain {
			if i > named && c.head.VaultLog.Seq < e.Seq {
				return fmt.Sprintf("HD-11 a: head %d for entry %d after head %d, which entry %d names", i, c.head.VaultLog.Seq,
					named, e.Seq)
			}
		}
	}
	return ""
}

// emptyVault adds a vault without items to the world: alice's, with bob as admin and carol as writer. An entry that takes
// a right to write names the empty chain there (03 VL-11).
func (w *sim) emptyVault() {
	x := w.devices[0]
	must := func(err error) {
		if err != nil {
			w.t.Fatalf("an empty vault: %v", err)
		}
	}
	must(x.start())
	v, err := x.e.CreateVault(w.ctx, x.d, logs.VaultShared, nil)
	must(err)
	must(x.e.Grant(w.ctx, x.d, v, []sync.Share{{Account: w.devices[1].account, Role: logs.RoleAdmin},
		{Account: w.devices[2].account, Role: logs.RoleWrite}}))
	w.vaults, x.vaults = append(w.vaults, v), append(x.vaults, v)
	w.check(x)
}

// simCollusion is a chain that the server makes up: the honest one up to the head keep, then heads of a signer for the
// given positions. entries is what it shows of the vault log first; then it shows all of it.
type simCollusion struct {
	vault   logs.ID
	by      simSigner
	keep    int
	at      []uint64
	entries int
	fresh   bool // the device has not read the vault before
	bare    bool // the heads are synced without the keys, which are loaded with a sync of the log
}

// colludeAction draws a made-up chain for x, signed by an account that can write in a vault or could.
func (w *sim) colludeAction(rt *rapid.T, x *simDevice) *simOp {
	h := w.past[0]
	var picks []simCollusion
	for _, v := range x.vaults {
		if !x.e.OwnerAccepted(v) {
			continue
		}
		for _, y := range w.devices {
			if y.e == nil || y.d.Identity() == nil || y.account == x.account || len(h.writes(v, y.account)) == 0 {
				continue
			}
			for _, by := range w.signers(y) {
				picks = append(picks, simCollusion{vault: v, by: by})
			}
		}
	}
	if len(picks) == 0 {
		return nil
	}
	c := picks[rapid.IntRange(0, len(picks)-1).Draw(rt, "signer")]
	log, chain := h.log(logs.KindVault, c.vault), h.chain(c.vault)
	c.keep = rapid.IntRange(0, len(chain)).Draw(rt, "keep")
	last := uint64(0)
	if c.keep > 0 {
		last = chain[c.keep-1].head.VaultLog.Seq
	}
	for range rapid.IntRange(0, 3).Draw(rt, "heads") {
		where := slices.DeleteFunc(h.writes(c.vault, c.by.account), func(seq uint64) bool { return seq < last })
		if len(where) == 0 {
			break
		}
		last = where[rapid.IntRange(0, len(where)-1).Draw(rt, "position")]
		c.at = append(c.at, last)
	}
	c.fresh, c.bare = rapid.Bool().Draw(rt, "new device"), rapid.Bool().Draw(rt, "bare")
	known := 0
	if m, ok := vaultMark(x.stored(), c.vault); ok && !c.fresh {
		known = int(m.Seq)
	}
	// Often just the entries that the heads name: then a device can accept them before it is shown the next entry.
	c.entries = min(max(known, int(last)+1), len(log))
	if !rapid.Bool().Draw(rt, "just enough") {
		c.entries = rapid.IntRange(min(known, len(log)-1)+1, len(log)).Draw(rt, "entries")
	}
	return &simOp{what: fmt.Sprintf("is shown %d heads of %s and %d made up by %s for %v, entries %d then %d (new %v)", c.keep,
		w.vaultName(c.vault), len(c.at), w.accountName(c.by.account), c.at, c.entries, len(log), c.fresh),
		vault: c.vault, fn: func() error { w.collude(x, c); return nil }}
}

// writes returns the positions of a vault log at which an account may write.
func (h *simHistory) writes(v, account logs.ID) []uint64 {
	var out []uint64
	for _, e := range h.log(logs.KindVault, v) {
		if simRank(h.role(v, account, e.Seq)) >= simRank(logs.RoleWrite) {
			out = append(out, e.Seq)
		}
	}
	return out
}

// madeUp returns the chain of a collusion and the records that hold it.
func (w *sim) madeUp(c simCollusion) ([]simHead, [][]byte) {
	h := w.past[0]
	log := h.log(logs.KindVault, c.vault)
	chain, records := slices.Clone(h.chain(c.vault)[:c.keep]), slices.Clone(w.back.Heads(c.vault)[:c.keep])
	for _, at := range c.at {
		head := items.Head{V: 1, Vault: items.ID(c.vault), Seq: uint64(len(chain)), Author: c.by.author,
			VaultLog: items.LogRef{Seq: at, Hash: items.Hash(log[at].Hash())}, Items: items.ItemsHash(nil)}
		next := simHead{}
		if n := len(chain); n > 0 {
			head.Prev, next.triples = &chain[n-1].hash, chain[n-1].triples
			head.Items = items.ItemsHash(next.triples)
		}
		signed := w.signHead(c.by.keys, head)
		next.head, next.hash = head, head.Hash()
		chain = append(chain, next)
		records = append(records, (&sync.HeadRecord{Head: signed, Changes: []items.Triple{}}).Encode())
	}
	return chain, records
}

// collude shows a copy of x the made-up chain, first with the beginning of the vault log, then with all of it, then to
// the next process, and checks after each step what the copy accepted.
func (w *sim) collude(x *simDevice, c simCollusion) {
	chain, records := w.madeUp(c)
	entries := c.entries
	y, srv := x.copyOver(w.back.Clone())
	if srv.Backend().Role(c.vault, x.account) == "" {
		srv.Backend().SetRole(c.vault, x.account, memserver.RoleRead)
	}
	if c.fresh {
		y.forget(c.vault)
	}
	cut := func(objects [][]byte, held, to int) [][]byte { // the payload starts where the client asked, up to the end held
		return objects[:min(max(0, to-(held-len(objects))), len(objects))]
	}
	srv.Add(harness.Mutation{Name: "entries", Sel: harness.Sel{Op: harness.OpGetLog, Kind: logs.KindVault, ID: c.vault},
		Edit: func(_ harness.Call, p *harness.Payload) {
			p.Bytes = cut(p.Bytes, len(w.back.Log(logs.LogID{Kind: logs.KindVault, ID: c.vault})), entries)
		}})
	srv.Add(harness.Mutation{Name: "chain", Sel: harness.Sel{Op: harness.OpGetHeads, ID: c.vault},
		Edit: func(_ harness.Call, p *harness.Payload) {
			p.Bytes = records[min(len(w.back.Heads(c.vault))-len(p.Bytes), len(records)):]
			p.End = harness.EndOf(p.Bytes, p.End)
		}})
	y.restart()
	if c.bare {
		y.takeKeys(x, c.vault)
	}
	stopped := false
	for _, stage := range []string{"first", "all", "restarted"} {
		if stage == "all" {
			entries = len(w.past[0].log(logs.KindVault, c.vault))
		}
		if stage == "restarted" {
			y.restart()
			if c.bare {
				y.takeKeys(x, c.vault)
			}
		}
		stopped = w.shown(y, c, chain, stage, entries, stopped)
	}
}

// restart starts a copy of a device from its files, with its identity and the keys of its account, but without a sync of
// any vault. What cannot be loaded because another own device has not finished a rotation is missing.
func (x *simDevice) restart() {
	x.stop()
	if _, _, err := x.load(); err != nil {
		x.w.t.Fatalf("a copy of %s does not start: %v", x.name, err)
	}
	if err := errors.Join(x.e.LoadIdentity(x.w.ctx, x.d), x.layer().LoadKeyring(x.w.ctx)); err != nil {
		x.w.t.Logf("    a copy of %s: %v", x.name, err)
	}
}

// takeKeys gives a copy the keys of a vault that the device y holds.
func (x *simDevice) takeKeys(y *simDevice, v logs.ID) {
	for epoch := range x.w.past[0].epoch(v, math.MaxUint64) + 1 {
		if tk, err := y.e.Keys().TK(items.ID(v), epoch); err == nil {
			_ = x.e.Keys().Add(y.e.VaultLog(v), epoch, tk) // the log of y ends before the epoch
		}
	}
}

// forget removes what the device stored about a vault, as on a device that was just added.
func (x *simDevice) forget(v logs.ID) {
	raw, err := x.files.Load(sync.StateFile)
	if err != nil {
		x.w.t.Fatalf("%s: no stored state: %v", x.name, err)
	}
	st, err := sync.OpenState(simStateKey, x.mark.Holder, raw)
	if err != nil {
		x.w.t.Fatalf("%s: the stored state does not open: %v", x.name, err)
	}
	st.Logs.Vaults = slices.DeleteFunc(st.Logs.Vaults, func(m sync.LogHWM) bool { return m.ID == v })
	st.Heads = slices.DeleteFunc(st.Heads, func(h sync.HeadState) bool { return h.Vault == v })
	st.Written = slices.DeleteFunc(st.Written, func(h sync.HeadRef) bool { return h.Vault == v })
	st.Copies = slices.DeleteFunc(st.Copies, func(c sync.LogCopy) bool { return c.Log.ID == v })
	_ = x.files.Save(sync.StateFile, simMust(sync.SealState(simStateKey, st))) // a MemStore takes every name
	x.mark = x.stored()
}

// shown syncs a copy of a device once with a made-up chain and checks what it accepted. It reports whether the chain
// contradicts an entry that the device knows now: then no later answer of this server may be accepted.
func (w *sim) shown(y *simDevice, c simCollusion, chain []simHead, stage string, entries int, stopped bool) bool {
	h := w.past[0]
	old, had := simHeadOf(y.stored(), c.vault)
	var err error
	if !c.bare {
		_, err = y.e.LoadVaultKeys(w.ctx, y.d, c.vault)
	}
	if err == nil {
		_, err = y.e.SyncVault(w.ctx, c.vault)
	}
	w.t.Logf("    %s: %v", stage, err)
	st := y.stored()
	now, has := simHeadOf(st, c.vault)
	mark, _ := vaultMark(st, c.vault)
	var barrier *items.BarrierError
	violated := errors.As(err, &barrier)
	if violated && mark.Seq != uint64(entries)-1 {
		w.t.Fatalf("CS-10: %s stops at entry %d and keeps the log only up to %d of %d", y.name, barrier.Barrier.Seq, mark.Seq, entries-1)
	}
	if err != nil {
		if had != has || old.Hash != now.Hash {
			w.t.Fatalf("Z1: %s refuses a chain (%v) and moves from head %d to %d", y.name, err, old.Seq, now.Seq)
		}
		w.stats[map[bool]string{true: simStopped, false: "made up: refused"}[violated]]++
		return stopped || violated
	}
	if stopped {
		w.t.Fatalf("Z1: %s stopped at an entry and goes on with the same chain (%s)", y.name, stage)
	}
	held := chain[:0]
	if has {
		if now.Seq >= uint64(len(chain)) || chain[now.Seq].hash != items.Hash(now.Hash) {
			w.t.Fatalf("Z2: %s reports no problem with a chain that does not hold its head %d", y.name, now.Seq)
		}
		held = chain[:now.Seq+1]
	}
	if len(held) != len(chain) || mark.Seq != uint64(entries)-1 {
		w.t.Fatalf("P4: %s accepts %d of %d heads and %d of %d entries, and reports nothing", y.name, len(held), len(chain),
			mark.Seq+1, entries)
	}
	if rule := h.unlawful(c.vault, held, entries); rule != "" {
		w.t.Fatalf("Z1-Z4: %s accepts a chain against %s (%s)", y.name, rule, stage)
	}
	w.stats[map[bool]string{true: "made up: accepted before the entry was shown", false: simLawful}[len(c.at) > 0 &&
		entries < len(h.log(logs.KindVault, c.vault))]]++
	return false
}

// stepDownAction lets an admin set its own role to read and rotate its account: it cannot anchor its entries any more,
// and the vault waits until another admin releases it (03 AN-4).
func (w *sim) stepDownAction(rt *rapid.T, x *simDevice, v logs.ID) *simOp {
	rotate := w.accountAction(rt, x, "identity")
	return &simOp{what: "gives up its rights in " + w.vaultName(v) + " and rotates", vault: v, target: x.account, fn: func() error {
		if err := x.syncVault(v); err != nil {
			return err
		}
		if w.lastAdmin(v, x.account) {
			return nil // it has to stay (03 VL-4)
		}
		if err := x.setRole(v, x.account, logs.RoleRead); err != nil {
			return err
		}
		w.stats["stepped down"]++
		return rotate.fn()
	}}
}

// lastAdmin reports whether nobody but an account is admin of a vault in the log and in the server's mirror, which another
// admin lowers before it removes somebody (05 RV-9): the server refuses to lower the last one there.
func (w *sim) lastAdmin(v, account logs.ID) bool {
	return !slices.ContainsFunc(w.devices, func(y *simDevice) bool {
		return y.account != account && w.past[0].now(v, y.account) == logs.RoleAdmin &&
			w.back.Role(v, y.account) == memserver.RoleAdmin
	})
}

// release lets an admin release what waits in a vault, if anything does (03 AN-4). Before that a copy of the device tries
// it at a server that adds a head after the look.
func (x *simDevice) release(v logs.ID) error {
	w := x.w
	shown, err := x.e.ReleasableVault(w.ctx, v)
	if err != nil {
		return err
	}
	if len(shown.Accounts()) == 0 {
		return nil
	}
	w.releaseMore(x, v)
	if _, err := x.e.ReleaseVault(w.ctx, x.d, v, shown); err != nil {
		return err
	}
	w.stats["released"]++
	return nil
}

// readmit helps devices for which a vault still waits although no admin has anything to release (OI-340): the devices of
// the admins accepted a head before its author rotated, gave up its rights and was removed, so they do not list it. An
// admin gives the author the right to write again and takes it away, which anchors its heads (04 HD-3).
// Only admins whose own sync of the vault succeeded do that; the others wait for a decision of their own (crossed).
func (w *sim) readmit(devices []*simDevice, last map[*simDevice]map[logs.ID]error) {
	for _, y := range devices {
		for _, v := range y.stuck {
			shown, err := y.e.ReleasableVault(w.ctx, v)
			if err != nil {
				w.t.Logf("%s: what waits in %s: %v", y.name, w.vaultName(v), err)
			}
			i := slices.IndexFunc(devices, func(x *simDevice) bool {
				return x.e != nil && w.past[0].now(v, x.account) == logs.RoleAdmin && last[x][v] == nil
			})
			if i < 0 || len(shown.Accounts()) == 0 {
				continue
			}
			x, author := devices[i], shown.Accounts()[0]
			if !x.e.OwnerAccepted(v) { // the user has not used the vault so far (05 SH-11)
				err := x.accept(v)
				if err == nil {
					_, err = x.refresh()
				}
				if err != nil {
					w.t.Fatalf("P2: %s cannot use %s: %v", x.name, w.vaultName(v), err)
				}
				if slices.Contains(x.stuck, v) { // now it sees what waits itself
					if err := x.release(v); err != nil {
						w.t.Fatalf("P2: %s cannot release %s: %v", x.name, w.vaultName(v), err)
					}
					w.check(x)
					return
				}
				w.check(x)
			}
			w.t.Logf("%s: admits %s to %s again and removes it", x.name, w.accountName(author), w.vaultName(v))
			give := func() error { return x.setRole(v, author, logs.RoleWrite) }
			if w.past[0].now(v, author) == logs.RoleNone {
				give = func() error {
					return x.e.Grant(w.ctx, x.d, v, []sync.Share{{Account: author, Role: logs.RoleWrite}})
				}
			}
			if err := give(); err != nil {
				w.t.Fatalf("P2: %s cannot admit %s again: %v", x.name, w.accountName(author), err)
			}
			w.check(x)
			if err := x.revoke(v, author); err != nil {
				w.t.Fatalf("P2: %s cannot remove %s again: %v", x.name, w.accountName(author), err)
			}
			w.check(x)
			w.stats["admitted again and removed (OI-340)"]++
			return // the others sync first
		}
	}
}

// releaseMore lets a copy of x look at what waits in a vault. Then a member that works with the server adds a valid head
// that x was not shown: x must not sign the release of what it was shown (04 HD-12), which would name the new end.
func (w *sim) releaseMore(x *simDevice, v logs.ID) {
	h := w.past[0]
	end := uint64(len(h.log(logs.KindVault, v))) - 1
	i := slices.IndexFunc(w.devices, func(y *simDevice) bool {
		return y.account != x.account && y.e != nil && y.d.Identity() != nil && simRank(h.role(v, y.account, end)) >= simRank(logs.RoleWrite)
	})
	if i < 0 {
		return
	}
	y, srv := x.copyOver(w.back.Clone())
	y.restart()
	shown, err := y.e.ReleasableVault(w.ctx, v)
	if err != nil || len(shown.Accounts()) == 0 {
		return // another device acted since the look of x
	}
	chain, back, by := h.chain(v), srv.Backend(), w.devices[i]
	made, records := w.madeUp(simCollusion{vault: v, keep: len(chain), at: []uint64{end},
		by: simSigner{keys: by.d.Identity(), author: by.e.Author()}})
	back.SetRole(v, by.account, memserver.RoleWrite)
	last := made[len(chain)]
	if err := back.Session(by.account).PutHead(w.ctx, v, sync.HeadAppend{Seq: last.head.Seq, LogSeq: end,
		Prev: (*logs.Hash)(last.head.Prev), Hash: logs.Hash(last.hash), Record: records[len(chain)]}); err != nil {
		w.t.Fatalf("the server does not take the added head: %v", err)
	}
	_, err = y.e.ReleaseVault(w.ctx, y.d, v, shown)
	if entries := len(back.Log(logs.LogID{Kind: logs.KindVault, ID: v})); err == nil || uint64(entries) != end+1 {
		w.t.Fatalf("Z4: %s was shown the end %+v and signs a release after another head: %v", x.name, shown.Mark.Head, err)
	}
	w.t.Logf("    not released after another head: %v", err)
	w.stats[map[bool]string{true: "release of what was not shown refused",
		false: "release fails for another reason"}[errors.Is(err, sync.ErrConflict)]]++
}
