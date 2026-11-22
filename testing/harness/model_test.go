package harness_test

// Model-based test across core/sync and the harness (spec/harness.md): random sequences of honest operations by one
// device (writes, updates, account-log and vault-log entries) interleaved with syncs of a second device, some of
// them under a random server mutation. The reference is the honest history (the writer's logs and head chain).
// Properties: a rejected sync leaves the reader's persisted state unchanged; an accepted sync never goes backwards
// and only accepts positions of the honest history; after a final honest sync the reader equals the reference.

import (
	"bytes"
	"testing"

	"pgregory.net/rapid"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// reference is the honest history as the writer produced it.
type reference struct {
	account []logs.Hash
	vault   []logs.Hash
	heads   []items.Hash
}

func (r *reference) refresh(x *device) {
	r.account = r.account[:0]
	for _, e := range x.d.Log().Entries() {
		r.account = append(r.account, e.Hash())
	}
	r.vault = r.vault[:0]
	for _, e := range x.e.VaultLog(x.vault).Entries() {
		r.vault = append(r.vault, e.Hash())
	}
	if h, ok := x.e.VaultState(x.vault).Head(); ok {
		if h.Seq == uint64(len(r.heads)) {
			r.heads = append(r.heads, h.Hash)
		}
	}
}

// consistent checks that an accepted state names only positions of the reference and did not go backwards.
func (r *reference) consistent(rt *rapid.T, prev, st *sync.ClientState, vault logs.ID) {
	a := st.Logs.Account
	if a.Seq >= uint64(len(r.account)) || r.account[a.Seq] != a.Hash {
		rt.Fatalf("accepted an account-log position outside the honest history: %d", a.Seq)
	}
	if a.Seq < prev.Logs.Account.Seq {
		rt.Fatalf("account high-water mark went back from %d to %d", prev.Logs.Account.Seq, a.Seq)
	}
	for _, h := range st.Logs.Vaults {
		if h.ID != vault {
			continue
		}
		if h.HWM.Seq >= uint64(len(r.vault)) || r.vault[h.HWM.Seq] != h.HWM.Hash {
			rt.Fatalf("accepted a vault-log position outside the honest history: %d", h.HWM.Seq)
		}
	}
	for _, h := range st.Heads {
		if h.Seq >= uint64(len(r.heads)) || r.heads[h.Seq] != items.Hash(h.Hash) {
			rt.Fatalf("accepted a head outside the honest history: %d", h.Seq)
		}
	}
	for _, p := range prev.Heads {
		for _, h := range st.Heads {
			if h.Vault == p.Vault && h.Seq < p.Seq {
				rt.Fatalf("head went back from %d to %d", p.Seq, h.Seq)
			}
		}
	}
}

// mutation draws one server lie against the reader.
func mutation(rt *rapid.T, n *net, y *device) harness.Mutation {
	reader := []string{"phone"}
	acct := harness.Sel{Clients: reader, Op: harness.OpGetLog, Kind: logs.KindAccount}
	vlog := harness.Sel{Clients: reader, Op: harness.OpGetLog, Kind: logs.KindVault}
	heads := harness.Sel{Clients: reader, Op: harness.OpGetHeads}
	blobs := harness.Sel{Clients: reader, Op: harness.OpGetBlobs}
	pick := rapid.SampledFrom([]harness.Sel{acct, vlog, heads, blobs})
	switch rapid.IntRange(0, 6).Draw(rt, "mutation") {
	case 0:
		return harness.Rollback(harness.Sel{Clients: reader}, n.back, rapid.IntRange(1, 8).Draw(rt, "writes"))
	case 1:
		return harness.DropAll(blobs)
	case 2:
		return harness.Drop(heads, func(i int, _ []byte) bool { return i == rapid.IntRange(0, 3).Draw(rt, "head") })
	case 3:
		return harness.Flip(pick.Draw(rt, "flip-op"), rapid.IntRange(-2, 2).Draw(rt, "index"),
			rapid.IntRange(-200, 200).Draw(rt, "pos"), byte(rapid.IntRange(1, 255).Draw(rt, "mask")))
	case 4:
		return harness.DropAll(acct)
	case 5:
		old := n.back.Heads(y.vault)
		if len(old) == 0 {
			return harness.DropAll(heads)
		}
		return harness.Replay(heads, rapid.IntRange(-1, 1).Draw(rt, "replay-at"),
			old[rapid.IntRange(0, len(old)-1).Draw(rt, "replayed")])
	default:
		return harness.Swap(pick.Draw(rt, "swap-op"), 0, -1)
	}
}

func TestModelSyncUnderMutations(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		n := newNet(t)
		x := n.create("laptop")
		y := x.pair("phone")
		ref := &reference{}
		ref.refresh(x)
		var itemsWritten []logs.ID
		steps := rapid.IntRange(1, 10).Draw(rt, "steps")
		for i := range steps {
			switch rapid.IntRange(0, 5).Draw(rt, "op") {
			case 0:
				id := logs.NewID()
				x.write(id, loginItem("new"))
				itemsWritten = append(itemsWritten, id)
			case 1:
				if len(itemsWritten) == 0 {
					continue
				}
				x.write(rapid.SampledFrom(itemsWritten).Draw(rt, "item"), loginItem("update"))
			case 2:
				out, err := x.d.AddCredential([]byte{byte(i), 1}, "credential")
				noErr(t, err)
				noErr(t, x.e.Publish(n.ctx, out))
			case 3:
				vl := x.e.VaultLog(x.vault)
				last, _ := vl.Entry(vl.Len() - 1)
				noErr(t, x.e.AppendVault(n.ctx, x.vault, []*logs.Entry{vaultEntryBy(t, x.vault, last, x, logs.TypeAnchor, logs.AnchorBody{})}))
			case 4:
				before := y.e.State()
				noErr(t, y.sync())
				ref.consistent(rt, before, y.e.State(), y.vault)
			default:
				m := mutation(rt, n, y)
				n.srv.Add(m)
				before := y.e.State()
				err := y.sync()
				n.srv.Reset()
				after := y.e.State()
				if err != nil {
					if !bytes.Equal(before.Encode(), after.Encode()) {
						rt.Fatalf("%s: rejected sync (%v) changed the state", m.Name, err)
					}
					continue
				}
				ref.consistent(rt, before, after, y.vault)
			}
			ref.refresh(x)
		}
		noErr(t, y.sync())
		st, want := y.e.State(), x.e.State()
		if st.Logs.Account != want.Logs.Account {
			rt.Fatalf("account: %v, reference %v", st.Logs.Account, want.Logs.Account)
		}
		if len(st.Heads) != len(want.Heads) {
			rt.Fatalf("heads: %d, reference %d", len(st.Heads), len(want.Heads))
		}
		for i := range st.Heads {
			if st.Heads[i].Hash != want.Heads[i].Hash || !bytes.Equal(encode(t, st.Heads[i].Items), encode(t, want.Heads[i].Items)) {
				rt.Fatal("head state differs from the reference")
			}
		}
		for i := range want.Logs.Vaults {
			if st.Logs.Vaults[i] != want.Logs.Vaults[i] {
				rt.Fatal("vault high-water mark differs from the reference")
			}
		}
	})
}
