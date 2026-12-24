package harness_test

// The properties of the simulation (simulation_test.go), checked against simHistory.

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// authority returns the device authority of the record.
func (x *simDevice) authority() logs.ID { return x.mark.Holder }

// body decodes an entry's body.
func simBody[T any](e *logs.Entry) T {
	var b T
	if err := cbor.Unmarshal(e.Body, &b); err != nil {
		panic(err)
	}
	return b
}

// role is an account's role in a vault after entry seq, replayed from the bodies alone.
func (h *simHistory) role(v, account logs.ID, seq uint64) logs.Role {
	r := logs.RoleNone
	for _, e := range h.log(logs.KindVault, v) {
		if e.Seq > seq {
			break
		}
		switch e.Type {
		case logs.TypeGenesis:
			if b := simBody[logs.VaultGenesisBody](e); b.Owner.Account.Account == account {
				r = logs.RoleAdmin
			}
		case logs.TypeGrant:
			if b := simBody[logs.GrantBody](e); b.Principal.Account.Account == account {
				r = b.Role
			}
		case logs.TypeSetRole:
			if b := simBody[logs.VaultSetRoleBody](e); b.Principal == account {
				r = b.Role
			}
		case logs.TypeRevoke:
			if simBody[logs.RevokeBody](e).Principal == account {
				r = logs.RoleNone
			}
		}
	}
	return r
}

// now is an account's role after the last entry.
func (h *simHistory) now(v, account logs.ID) logs.Role {
	return h.role(v, account, uint64(len(h.log(logs.KindVault, v)))-1)
}

// lost returns the last entry from position from on that removed an account from a vault.
func (h *simHistory) lost(v, account logs.ID, from uint64) (uint64, bool) {
	at, ok := uint64(0), false
	for _, e := range h.log(logs.KindVault, v) {
		if e.Seq >= from && e.Type == logs.TypeRevoke && simBody[logs.RevokeBody](e).Principal == account {
			at, ok = e.Seq, true
		}
	}
	return at, ok
}

// commit is the commitment to a vault's key of an epoch.
func (h *simHistory) commit(v logs.ID, epoch uint64) logs.Hash {
	for _, e := range h.log(logs.KindVault, v) {
		switch e.Type {
		case logs.TypeGenesis:
			if epoch == 0 {
				return simBody[logs.VaultGenesisBody](e).TKCommit
			}
		case logs.TypeRotate:
			if b := simBody[logs.VaultRotateBody](e); b.Epoch == epoch {
				return b.TKCommit
			}
		}
	}
	return logs.Hash{}
}

// epoch is the epoch of a vault after entry seq.
func (h *simHistory) epoch(v logs.ID, seq uint64) uint64 {
	ep := uint64(0)
	for _, e := range h.log(logs.KindVault, v) {
		if e.Seq <= seq && e.Type == logs.TypeRotate {
			ep++
		}
	}
	return ep
}

// check compares the stored state of a device with its last one and with the history (P4, P6), and the chains of the
// honest server with the rights in the logs (P1, P3).
func (w *sim) check(x *simDevice) {
	st := x.stored()
	w.forward(x, x.mark, st)
	x.mark = st
	if x.e != nil && !bytes.Equal(x.e.State().Encode(), st.Encode()) {
		w.t.Fatalf("P4: %s: the running client holds another state than its file", x.name)
	}
	w.genuine(x, st)
	w.chains()
}

// forward checks that no stored mark goes back or disappears (P4).
func (w *sim) forward(x *simDevice, old, st *sync.ClientState) {
	back := func(what string, from, to uint64) {
		if to < from {
			w.t.Fatalf("P4: %s: the mark of %s went back from %d to %d", x.name, what, from, to)
		}
	}
	back("the account log", old.Logs.Account.Seq, st.Logs.Account.Seq)
	back("the state's writes", old.Counter, st.Counter)
	for _, l := range []struct {
		name    string
		old, st []sync.LogHWM
	}{{"a vault log", old.Logs.Vaults, st.Logs.Vaults}, {"an org log", old.Logs.Orgs, st.Logs.Orgs}} {
		for _, o := range l.old {
			found := false
			for _, n := range l.st {
				if n.ID == o.ID {
					found = true
					back(l.name, o.HWM.Seq, n.HWM.Seq)
				}
			}
			if !found {
				w.t.Fatalf("P4: %s: the mark of %s is gone", x.name, l.name)
			}
		}
	}
	for _, o := range old.Heads {
		n, ok := simHeadOf(st, o.Vault)
		if !ok {
			w.t.Fatalf("P4: %s: the head of %s is gone", x.name, w.vaultName(o.Vault))
		}
		back("the head of "+w.vaultName(o.Vault), o.Seq, n.Seq)
	}
	for _, o := range old.Peers {
		for _, n := range st.Peers {
			if n.Account.Account == o.Account.Account {
				back("the log of "+w.accountName(o.Account.Account), o.Seen.Seq, n.Seen.Seq)
			}
		}
	}
}

func simHeadOf(st *sync.ClientState, v logs.ID) (sync.HeadState, bool) {
	for _, h := range st.Heads {
		if h.Vault == v {
			return h, true
		}
	}
	return sync.HeadState{}, false
}

// genuine checks that every stored position belongs to a history honest clients wrote, and that the items of a head are
// those the chain gives (P6).
func (w *sim) genuine(x *simDevice, st *sync.ClientState) {
	holds := func(kind logs.Kind, id logs.ID, ref logs.LogRef) {
		if ref.Hash == (logs.Hash{}) {
			return
		}
		for _, h := range w.past {
			if h.holds(kind, id, ref) {
				return
			}
		}
		w.t.Fatalf("P6: %s accepted position %d of a log (%s) that no honest client wrote", x.name, ref.Seq, kind)
	}
	holds(logs.KindAccount, x.account, st.Logs.Account)
	for _, m := range st.Logs.Vaults {
		holds(logs.KindVault, m.ID, m.HWM)
	}
	for _, m := range st.Logs.Orgs {
		holds(logs.KindOrg, m.ID, m.HWM)
	}
	for _, p := range st.Peers {
		holds(logs.KindAccount, p.Account.Account, p.Seen)
	}
	for _, hs := range st.Heads {
		if !w.genuineHead(hs) {
			w.t.Fatalf("P6: %s accepted head %d of %s, which is not in the honest history", x.name, hs.Seq, w.vaultName(hs.Vault))
		}
	}
}

func (w *sim) genuineHead(hs sync.HeadState) bool {
	for _, h := range w.past {
		c := h.chain(hs.Vault)
		if hs.Seq >= uint64(len(c)) || c[hs.Seq].hash != items.Hash(hs.Hash) {
			continue
		}
		return slices.Equal(c[hs.Seq].triples, hs.Items)
	}
	return false
}

// chains checks the new heads at the honest server: the author may write at the position the head names, positions
// never go back, and every revision uses the epoch of its position (P3). Every entry that takes a right to write away
// names the head that was the last one when it was stored (04 HD-11, HD-12).
func (w *sim) chains() {
	h := w.past[0]
	for _, v := range w.vaults {
		c := h.chain(v)
		w.bounds(v, h.log(logs.KindVault, v), c)
		for i := w.checked[v]; i < len(c); i++ {
			head := c[i].head
			if i > 0 && head.VaultLog.Seq < c[i-1].head.VaultLog.Seq {
				w.t.Fatalf("P3: head %d of %s names an older position than the head before it", i, w.vaultName(v))
			}
			if r := h.role(v, logs.ID(head.Author.Account), head.VaultLog.Seq); simRank(r) < simRank(logs.RoleWrite) {
				w.t.Fatalf("P3: head %d of %s by %s, who has role %q at its position", i, w.vaultName(v),
					w.accountName(logs.ID(head.Author.Account)), r)
			}
			for _, t := range c[i].changes {
				if rec := w.wrote[t.Blob]; rec != nil && rec.epoch != w.named(v, head.VaultLog).epoch(v, head.VaultLog.Seq) {
					w.t.Fatalf("P3: head %d of %s holds a revision under epoch %d", i, w.vaultName(v), rec.epoch)
				}
			}
		}
		w.checked[v] = len(c)
	}
	for ; w.stored < len(w.pending); w.stored++ {
		if rec := w.pending[w.stored]; !slices.ContainsFunc(w.past, func(h *simHistory) bool { return w.landed(h, rec) }) {
			w.t.Fatalf("P1: %s reported %q as written, but the server does not have it", rec.by.name, rec.title)
		}
	}
	if !w.lying {
		w.pending, w.stored = nil, 0
	}
}

// named is the history whose log of a vault holds the entry that a head names. A device to which the server showed a
// branch writes heads for the entries of that branch, also after the server ended the lie; the honest server stores
// them, since it knows the position but not the hash, and the readers refuse them (04 HD-2).
func (w *sim) named(v logs.ID, ref items.LogRef) *simHistory {
	for _, h := range w.past {
		if l := h.log(logs.KindVault, v); ref.Seq < uint64(len(l)) && items.Hash(l[ref.Seq].Hash()) == ref.Hash {
			return h
		}
	}
	return w.past[0]
}

// bounds checks the entries of a vault that must name a head against the chain c.
func (w *sim) bounds(v logs.ID, l []*logs.Entry, c []simHead) {
	for _, e := range l {
		bound, ok := simBound(e)
		if !ok {
			continue
		}
		named := uint64(0) // the number of heads up to the named one
		if ref, some := bound.Head(); some {
			named = ref.Seq + 1
			if named > uint64(len(c)) || logs.Hash(c[ref.Seq].hash) != ref.Hash {
				w.t.Fatalf("HD-12: entry %d of %s names head %d, which the server does not have", e.Seq, w.vaultName(v), ref.Seq)
			}
		} else if bound.IsZero() {
			w.t.Fatalf("HD-12: entry %d of %s names no head", e.Seq, w.vaultName(v))
		}
		for i, head := range c {
			if before := head.head.VaultLog.Seq < e.Seq; before != (uint64(i) < named) {
				w.t.Fatalf("HD-11: entry %d of %s names head %d, but head %d stands at entry %d", e.Seq, w.vaultName(v),
					int64(named)-1, i, head.head.VaultLog.Seq)
			}
		}
	}
}

// landed reports whether a history has a revision: a head of its chain names it, and its content is there.
func (w *sim) landed(h *simHistory, rec *simWrite) bool {
	for _, head := range h.chain(rec.vault) {
		for _, t := range head.changes {
			if w.wrote[t.Blob] == rec {
				_, ok := h.back.Blob(rec.vault, sync.BlobRef{Item: logs.ID(t.Item), Rev: t.Rev, Hash: logs.Hash(t.Blob)})
				return ok
			}
		}
	}
	return false
}

// settle ends every disturbance, lets the devices sync until nobody writes any more and compares all of them (P1, P2, P3).
func (w *sim) settle() {
	w.srv.Reset()
	w.t.Logf("settle")
	var devices []*simDevice
	for _, x := range w.devices {
		x.link.offline, x.link.fault = false, nil
		if !x.removed() {
			devices = append(devices, x)
		}
	}
	const limit = 8
	last, alarm := map[*simDevice]map[logs.ID]error{}, map[*simDevice]error{}
	for round := 0; ; round++ {
		before := w.back.Writes()
		for _, x := range devices {
			w.clock += 60
			var err error
			if x.e == nil {
				err = x.start()
			}
			if err == nil {
				last[x], err = x.refresh()
			}
			for _, v := range x.stuck { // the user of an admin decides to release what waits (03 AN-4)
				if w.past[0].now(v, x.account) == logs.RoleAdmin {
					if rerr := x.release(v); rerr != nil {
						w.t.Logf("%s: release of %s: %v", x.name, w.vaultName(v), rerr)
						w.noAlarm(x, "release at the end", rerr)
					}
				}
			}
			w.check(x)
			delete(alarm, x)
			if err != nil {
				alarm[x] = err // it counts if it is still there when nobody writes any more
				w.noAlarm(x, "sync at the end", err)
				x.stop()
			}
		}
		if w.back.Writes() == before {
			w.readmit(devices, last)
		}
		if w.back.Writes() == before {
			break
		}
		if round == limit {
			w.t.Fatalf("P2: the devices still write after %d rounds", limit)
		}
	}
	syncs := func(x *simDevice, v logs.ID) bool {
		return slices.Contains(devices, x) && alarm[x] == nil && last[x][v] == nil
	}
	for _, x := range devices {
		if err := alarm[x]; err != nil {
			if errors.Is(err, logs.ErrAnchorPending) && w.orphaned(x) {
				w.stats["personal vault waits for a removed device (AN-2)"]++
				continue
			}
			if !w.lasting {
				w.t.Fatalf("P2: %s does not sync at the end: %v", x.name, err)
			}
			w.t.Logf("%s: %v", x.name, err)
			w.stats["ALARM "+err.Error()]++
			continue
		}
		w.converged(x, last[x])
	}
	for _, rec := range w.pending { // left over when the server lied
		if w.past[0].now(rec.vault, rec.by.account) == logs.RoleNone {
			continue // written on another branch; the device sees that its account lost the vault
		}
		if err := errors.Join(alarm[rec.by], last[rec.by][rec.vault]); err == nil && !w.landed(w.past[0], rec) {
			w.t.Fatalf("P1: %s reported %q as written, the server does not have it, and the device reports nothing",
				rec.by.name, rec.title)
		}
	}
	for _, x := range w.devices {
		w.keys(x)
	}
	w.mirror(syncs)
}

// mirror checks that the server's access mirror gives every account the role of the log at the end (05 RV-9), unless
// something still waits: a follow-up at a device that does not sync the vault (it was removed, or its account is no
// admin now), a role change of the simulation that broke off, a role from an older log that a lying server
// showed, or a grant that nobody can settle (abandoned).
func (w *sim) mirror(syncs func(*simDevice, logs.ID) bool) {
	if w.lasting {
		return
	}
	h := w.past[0]
	for _, v := range w.vaults {
		if slices.ContainsFunc(w.devices, func(x *simDevice) bool {
			return (!syncs(x, v) || h.now(v, x.account) != logs.RoleAdmin) &&
				slices.ContainsFunc(x.stored().Outbox, func(f sync.Followup) bool { return f.Log.ID == v })
		}) {
			w.stats["mirror waits"]++
			continue
		}
		for _, x := range w.devices {
			if k := [2]logs.ID{v, x.account}; w.unsettled[k] || w.oldRole[k] {
				continue
			}
			if w.abandoned(v, x.account) {
				w.stats["role of an unfinished grant (OI-342)"]++
				continue
			}
			if got, want := w.back.Role(v, x.account), string(h.now(v, x.account)); got != want {
				w.t.Fatalf("RV-9: the server gives %s role %q in %s, the log %q", w.accountName(x.account), got, w.vaultName(v), want)
			}
		}
	}
}

// abandoned reports whether an account that the log of a vault never named may have a role at the server because a grant
// broke off before its entry, and the account that granted is no admin any more: nobody settles that role (OI-342).
func (w *sim) abandoned(v, account logs.ID) bool {
	h := w.past[0]
	named := slices.ContainsFunc(h.log(logs.KindVault, v), func(e *logs.Entry) bool {
		if e.Type != logs.TypeGrant {
			return false
		}
		p := simBody[logs.GrantBody](e).Principal.Account
		return p != nil && p.Account == account
	})
	return !named && slices.ContainsFunc(w.raised[[2]logs.ID{v, account}], func(by logs.ID) bool {
		return h.now(v, by) != logs.RoleAdmin
	})
}

// shutOut reports whether a member has no role at the server because a device took it from an older log, which the lying
// server showed it (05 RV-9). The server then does not list the vault to that account, so its devices cannot sync it.
func (w *sim) shutOut(v, account logs.ID) bool {
	return w.oldRole[[2]logs.ID{v, account}] && w.back.Role(v, account) == "" && w.past[0].now(v, account) != logs.RoleNone
}

// keys checks what an account can still open (P3): the device holds no key of an epoch that began when its account was
// no member, and the server holds no envelope for the account that names none of its memberships.
func (w *sim) keys(x *simDevice) {
	h := w.past[0]
	for _, v := range w.vaults {
		last, member := uint64(0), false // the last epoch the account was a member in
		named := map[logs.Hash]bool{}
		for _, e := range h.log(logs.KindVault, v) {
			switch e.Type {
			case logs.TypeRotate:
				for _, r := range simBody[logs.VaultRotateBody](e).Envelopes {
					if r.Principal == x.account {
						named[r.Envelope] = true
						if h.role(v, x.account, e.Seq) == logs.RoleNone {
							w.t.Fatalf("P3: rotation %d of %s has an envelope for %s, who is no member", e.Seq, w.vaultName(v),
								w.accountName(x.account))
						}
					}
				}
			case logs.TypeGrant:
				if b := simBody[logs.GrantBody](e); b.Principal.Account.Account == x.account {
					named[b.Envelope] = true
				}
			}
			if h.role(v, x.account, e.Seq) != logs.RoleNone {
				last, member = h.epoch(v, e.Seq), true
			}
		}
		envs, err := w.back.Session(x.account).GetVaultEnvelopes(w.ctx, v, 0)
		for _, e := range envs {
			if !named[logs.HashOf(e.Payload)] {
				w.t.Fatalf("P3: the server holds an envelope of %s for %s that no entry names", w.vaultName(v), w.accountName(x.account))
			}
		}
		if err != nil && h.now(v, x.account) != logs.RoleNone && !w.shutOut(v, x.account) {
			w.t.Fatalf("P2: the server refuses the envelopes of %s to %s: %v", w.vaultName(v), w.accountName(x.account), err)
		}
		if x.e == nil {
			continue
		}
		for ep := uint64(0); ep <= h.epoch(v, uint64(len(h.log(logs.KindVault, v)))); ep++ {
			tk, err := x.e.Keys().TK(items.ID(v), ep)
			if err != nil || logs.TKCommit(v, ep, tk) != h.commit(v, ep) {
				continue // none, or the key of another branch
			}
			if !member || ep > last {
				w.t.Fatalf("P3: %s holds the key of epoch %d of %s, its account was a member until epoch %d", x.name, ep,
					w.vaultName(v), last)
			}
		}
	}
}

// removed reports whether the account log of the honest server says that the device was removed.
func (x *simDevice) removed() bool {
	for _, e := range x.w.past[0].log(logs.KindAccount, x.account) {
		if e.Type == logs.TypeRemoveAuthority && simBody[logs.RemoveAuthorityBody](e).Authority == x.authority() {
			return true
		}
	}
	return false
}

// unsent returns the envelopes with keys for an account that the vault log names since its last grant and the server
// does not hold.
func (h *simHistory) unsent(v, account logs.ID) []logs.Hash {
	var want []logs.Hash
	for _, e := range h.log(logs.KindVault, v) {
		switch e.Type {
		case logs.TypeGrant:
			if b := simBody[logs.GrantBody](e); b.Principal.Account.Account == account {
				want = []logs.Hash{b.Envelope}
			}
		case logs.TypeRotate:
			for _, r := range simBody[logs.VaultRotateBody](e).Envelopes {
				if r.Principal == account {
					want = append(want, r.Envelope)
				}
			}
		}
	}
	envs, _ := h.back.Session(account).GetVaultEnvelopes(context.Background(), v, 0) // refused: the membership is missing
	for _, e := range envs {
		want = slices.DeleteFunc(want, func(x logs.Hash) bool { return x == logs.HashOf(e.Payload) })
	}
	return want
}

// unanchored reports whether, in the org log or one of the vaults, the last object of an account was signed with an
// identity that the account has rotated since (03 AN-1).
func (h *simHistory) unanchored(vaults ...logs.ID) bool {
	last := map[logs.ID]uint64{} // per account: the account-log position its last object names
	stale := func() bool {
		for account, seq := range last {
			for _, e := range h.log(logs.KindAccount, account) {
				if e.Seq > seq && e.Type == logs.TypeRotate {
					return true
				}
			}
		}
		clear(last)
		return false
	}
	entries := func(l []*logs.Entry) {
		for _, e := range l {
			for _, s := range e.Signers {
				last[s.Account] = s.Ref.Seq
			}
			if e.Log.Kind == logs.KindVault && e.Type == logs.TypeAnchor {
				for _, id := range simBody[logs.VaultAnchorBody](e).Release {
					delete(last, id) // 03 AN-4
				}
			}
		}
	}
	entries(h.log(logs.KindOrg, h.org))
	if stale() {
		return true
	}
	for _, v := range vaults {
		entries(h.log(logs.KindVault, v))
		if stale() {
			return true
		}
		for _, c := range h.chain(v) {
			last[logs.ID(c.head.Author.Account)] = c.head.Author.Ref.Seq
		}
		if stale() {
			return true
		}
	}
	return false
}

// waiting reports whether a vault waits for a decision of its admins (crossed), for an account whose personal vault
// waits for one (orphaned), or for a writer that needs a new grant before it can anchor its heads (keyless).
func (w *sim) waiting(v logs.ID) bool {
	return w.waits[v] || w.keyless(v) || slices.ContainsFunc(w.devices, func(x *simDevice) bool {
		return w.orphaned(x) && w.past[0].unseen(&sync.ClientState{}, v, x.account)
	})
}

// keyless reports whether the last head of a member with the right to write was signed before the member rotated its
// account, and the member cannot sign a new one because the envelope of the vault's key was lost with its device
// (lostWithDevice). Devices that did not accept the head before the rotation wait for it (03 AN-1).
func (w *sim) keyless(v logs.ID) bool {
	h := w.past[0]
	return slices.ContainsFunc(w.devices, func(x *simDevice) bool {
		if simRank(h.now(v, x.account)) < simRank(logs.RoleWrite) || !w.lostWithDevice(v, x.account) {
			return false
		}
		var last *simHead
		for _, c := range h.chain(v) {
			if logs.ID(c.head.Author.Account) == x.account {
				last = &c
			}
		}
		return last != nil && slices.ContainsFunc(h.log(logs.KindAccount, x.account), func(e *logs.Entry) bool {
			return e.Seq > last.head.Author.Ref.Seq && e.Type == logs.TypeRotate
		})
	})
}

// orphaned reports whether the personal vault of an account ends with a head that crossed a rotation of the account
// (crossed) and whose device was removed. The device that signed such a head knows it and anchors it (07 CS-13b); no
// other one can tell it from a forgery (03 AN-2).
func (w *sim) orphaned(x *simDevice) bool {
	h := w.past[0]
	var last *simDevice
	for _, c := range h.chain(x.personal()) {
		switch at := c.head.Author.Ref.Seq; {
		case !slices.ContainsFunc(h.log(logs.KindAccount, x.account), func(e *logs.Entry) bool {
			return e.Seq > at && e.Type == logs.TypeRotate
		}):
			last = nil // anchored
		case w.signed[c.hash] != nil:
			last = w.signed[c.hash]
		}
	}
	return w.waits[x.personal()] && last != nil && last.removed()
}

// lostWithDevice reports whether a member waits for an envelope that the only device holding it cannot send any more: the
// device was removed, or its account is no admin of the vault now, between the entry and the envelope (05 SH-9). The
// member's client says that it has no key (sync.ErrNoKey); a new grant helps, or making the sender an admin again.
func (w *sim) lostWithDevice(v, account logs.ID) bool {
	for _, want := range w.past[0].unsent(v, account) {
		for _, x := range w.devices {
			barred := x.removed() || w.past[0].now(v, x.account) != logs.RoleAdmin
			if barred && slices.ContainsFunc(x.mark.Outbox, func(f sync.Followup) bool {
				return len(f.Payload) > 0 && logs.HashOf(f.Payload) == want
			}) {
				return true
			}
		}
	}
	return false
}

// converged compares a device with the honest server after the end of all disturbances (P1, P2).
func (w *sim) converged(x *simDevice, failed map[logs.ID]error) {
	h, st, personal := w.past[0], x.stored(), x.personal()
	own := h.log(logs.KindAccount, x.account)
	if st.Logs.Account != own[len(own)-1].Ref() {
		w.t.Fatalf("P2: %s: account log at %d, the server at %d", x.name, st.Logs.Account.Seq, len(own)-1)
	}
	for _, v := range append([]logs.ID{personal}, w.vaults...) {
		if v != personal && h.now(v, x.account) == logs.RoleNone {
			continue
		}
		if w.shutOut(v, x.account) {
			w.stats["shut out by a role from an older log (RV-9)"]++
			continue
		}
		hs, has := simHeadOf(st, v)
		if slices.Contains(x.waiting, v) {
			if has {
				w.t.Fatalf("SH-11: %s keeps items of %s, whose owner is not accepted", x.name, w.vaultName(v))
			}
			continue
		}
		if err := failed[v]; err != nil {
			if w.lasting {
				w.stats["ALARM vault "+err.Error()]++
				continue
			}
			if w.waiting(v) { // false alarms are checked for by simDevice.refresh
				w.stats["vault waits (AN-2)"]++
				continue
			}
			if errors.Is(err, sync.ErrNoKey) && w.lostWithDevice(v, x.account) {
				w.stats["envelope lost with its device"]++
				continue
			}
			w.describe(v)
			w.t.Fatalf("P2: %s does not sync %s at the end: %v", x.name, w.vaultName(v), err)
		}
		l, c := h.log(logs.KindVault, v), h.chain(v)
		if m, _ := vaultMark(st, v); m != l[len(l)-1].Ref() {
			w.t.Fatalf("P2: %s: log of %s at %d, the server at %d", x.name, w.vaultName(v), m.Seq, len(l)-1)
		}
		if len(c) == 0 {
			continue
		}
		if !has || items.Hash(hs.Hash) != c[len(c)-1].hash || !slices.Equal(hs.Items, c[len(c)-1].triples) {
			w.t.Fatalf("P2: %s: head of %s at %d, the server at %d", x.name, w.vaultName(v), hs.Seq, len(c)-1)
		}
		for _, t := range hs.Items {
			rev, err := x.e.Open(v, logs.ID(t.Item))
			if err != nil {
				w.t.Fatalf("P1: %s cannot open an item of %s: %v", x.name, w.vaultName(v), err)
			}
			p, err := rev.Plain()
			if err != nil {
				w.t.Fatalf("P1: %s: %v", x.name, err)
			}
			if rec := w.wrote[t.Blob]; rec != nil && p.Title != rec.title {
				w.t.Fatalf("P1: %s reads %q where %q was written", x.name, p.Title, rec.title)
			}
		}
	}
}

// describe logs what the server holds of a vault: who signed what at which position of the own account log.
func (w *sim) describe(v logs.ID) {
	for _, e := range w.past[0].log(logs.KindVault, v) {
		for _, s := range e.Signers {
			w.t.Logf("  %s entry %d: %s by %s@%d", w.vaultName(v), e.Seq, e.Type, w.accountName(s.Account), s.Ref.Seq)
		}
	}
	for _, c := range w.past[0].chain(v) {
		a := c.head.Author
		w.t.Logf("  %s head %d: %s@%d at entry %d", w.vaultName(v), c.head.Seq, w.accountName(logs.ID(a.Account)), a.Ref.Seq,
			c.head.VaultLog.Seq)
	}
}
