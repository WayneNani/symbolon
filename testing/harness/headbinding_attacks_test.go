package harness_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// Entries that name a head (03 VL-11, 04 HD-11, HD-12, SY-10), written by honest clients: alice removes bob, who works
// together with the server. The server keeps a second store in which bob still writes, and shows the heads of either one.

// collusion is a vault of alice that bob and carol write. Carol has not opened it yet.
type collusion struct {
	n                 *net
	alice, bob, carol *device
	vault             logs.ID
}

func newCollusion(t *testing.T) *collusion {
	t.Helper()
	f := newFamily(t)
	c := &collusion{n: f.n, alice: f.alice}
	c.bob, c.carol = f.join(t, "bob", f.alice, f.alice), f.join(t, "carol", f.alice, f.alice)
	c.vault = shareWith(t, f.alice, logs.RoleWrite, c.bob, c.carol)
	mustRead(t, c.bob, c.vault, 1)
	return c
}

// second returns a copy of the store that bob, and only he, works with from now on.
func (c *collusion) second() *memserver.Server {
	other := c.n.back.Clone()
	c.n.srv.Add(harness.Fork([]string{"bob"}, other))
	return other
}

// headsFrom shows a device the item changes of another store with the vault log of the usual one.
func (c *collusion) headsFrom(x *device, other *memserver.Server) {
	for _, op := range []harness.Op{harness.OpGetHeads, harness.OpGetBlobs} {
		c.n.srv.Add(harness.Mutation{Name: "HeadsFrom", Sel: harness.Sel{Clients: []string{x.name}, Op: op, ID: c.vault},
			Route: func(_ harness.Call, account logs.ID) sync.Transport { return other.Session(account) }})
	}
}

// removes lets alice remove bob, and returns the head that her entries name.
func (c *collusion) removes(t *testing.T) logs.HeadBinding {
	t.Helper()
	_, err := c.alice.e.Revoke(c.n.ctx, c.alice.d, c.vault, []logs.ID{acctOf(c.bob)})
	noErr(t, err)
	bs := c.alice.e.VaultLog(c.vault).Barriers()
	if len(bs) != 2 || bs[0].Head != bs[1].Head {
		t.Fatalf("revoke and rotate name %+v", bs)
	}
	return bs[0].Head
}

// stops checks that x stops at a barrier with want, keeps the mark of the vault log and the items it had, and stops
// again after a restart.
func (c *collusion) stops(t *testing.T, x *device, want error) *items.BarrierError {
	t.Helper()
	before := x.e.VaultState(c.vault).Triples()
	var be *items.BarrierError
	for range 2 {
		_, err := readVault(x, c.vault)
		if !errors.Is(err, want) || !errors.As(err, &be) {
			t.Fatalf("%s: %v, want %v at a barrier", x.name, err, want)
		}
		if mark := x.e.State().Logs.Vaults; !slices.ContainsFunc(mark, func(m sync.LogHWM) bool {
			return m.ID == c.vault && m.HWM.Seq == uint64(vaultLen(c.n, c.vault)-1)
		}) {
			t.Fatalf("%s forgot the log: %+v", x.name, mark)
		}
		if got := x.e.VaultState(c.vault).Triples(); !slices.Equal(got, before) {
			t.Fatalf("%s: items %v, had %v", x.name, got, before)
		}
		x.reopen()
	}
	return be
}

// TestRule_HD11_InsertAfterRemoval (04 HD-11 a): the server stores a head that bob signs after his removal, for the
// position before it.
func TestRule_HD11_InsertAfterRemoval(t *testing.T) {
	c := newCollusion(t)
	mustRead(t, c.carol, c.vault, 1)
	other := c.second()
	named := c.removes(t)
	writeSecret(t, c.bob, c.vault, logs.NewID(), "BOB", "after the removal")
	c.headsFrom(c.carol, other)
	if be := c.stops(t, c.carol, sync.ErrFork); logs.BindHead(logs.HeadRef{Seq: be.Barrier.Head.Seq,
		Hash: logs.Hash(be.Barrier.Head.Hash)}) != named || be.Head.Seq != be.Barrier.Head.Seq+1 {
		t.Fatalf("reported %+v", be)
	}
	c.n.srv.Reset()
	mustRead(t, c.carol, c.vault, 1)
}

// TestRule_HD11_OtherHead (04 HD-11 b): the server shows carol another head than the one that alice named, with the same
// number.
func TestRule_HD11_OtherHead(t *testing.T) {
	c := newCollusion(t)
	other := c.second()
	writeSecret(t, c.bob, c.vault, logs.NewID(), "BOB", "for carol")
	writeSecret(t, c.alice, c.vault, logs.NewID(), "ALICE", "for the others")
	c.removes(t)
	c.headsFrom(c.carol, other)
	if be := c.stops(t, c.carol, sync.ErrFork); be.Head.Seq != be.Barrier.Head.Seq {
		t.Fatalf("reported %+v", be)
	}
	c.n.srv.Reset()
	mustRead(t, c.carol, c.vault, 2)
}

// TestRule_HD11_ShortChain (04 HD-11 c): a client that never read the vault is shown a chain that ends before the head
// that alice named.
func TestRule_HD11_ShortChain(t *testing.T) {
	c := newCollusion(t)
	short := c.n.back.Clone()
	writeSecret(t, c.alice, c.vault, logs.NewID(), "ALICE", "withheld")
	c.removes(t)
	c.headsFrom(c.carol, short)
	if be := c.stops(t, c.carol, sync.ErrMissing); be.Head.Seq+1 != be.Barrier.Head.Seq {
		t.Fatalf("reported %+v", be)
	}
	c.n.srv.Reset()
	mustRead(t, c.carol, c.vault, 2)
}

// TestRule_HD11_EmptyVault (03 VL-11 null): bob is removed from a vault without item changes and writes its first head
// for the position before.
func TestRule_HD11_EmptyVault(t *testing.T) {
	c := newCollusion(t)
	var err error
	c.vault, err = c.alice.e.CreateVault(c.n.ctx, c.alice.d, logs.VaultShared, nil)
	noErr(t, err)
	noErr(t, c.alice.e.Grant(c.n.ctx, c.alice.d, c.vault, []sync.Share{{Account: acctOf(c.bob), Role: logs.RoleWrite},
		{Account: acctOf(c.carol), Role: logs.RoleRead}}))
	mustRead(t, c.bob, c.vault, 0)
	other := c.second()
	if named := c.removes(t); named != logs.NoHead() {
		t.Fatalf("names %+v", named)
	}
	writeSecret(t, c.bob, c.vault, logs.NewID(), "BOB", "first")
	c.headsFrom(c.carol, other)
	_ = c.stops(t, c.carol, sync.ErrFork)
	c.n.srv.Reset()
	mustRead(t, c.carol, c.vault, 0)
}

// TestRule_HD11_ReleaseShownHeads (03 AN-4, 04 HD-12): carol releases what waits for bob. The head she was shown can be
// used; one that bob signs afterwards for the old position cannot.
func TestRule_HD11_ReleaseShownHeads(t *testing.T) {
	f, vault, bob, carol := selfDemotedVault(t)
	c := &collusion{n: f.n, alice: f.alice, bob: bob, carol: carol, vault: vault}
	r, err := carol.e.ReleasableVault(c.n.ctx, vault)
	noErr(t, err)
	if len(r.Heads) != 1 || r.Mark.Head != servedEnd(t, carol.transport(), vault) {
		t.Fatalf("shown %+v, %+v", r.Heads, r.Mark)
	}
	_, err = carol.e.ReleaseVault(c.n.ctx, carol.d, vault, r)
	noErr(t, err)
	mustRead(t, f.alice, vault, 2)

	page, err := f.alice.transport().GetHeads(bgCtx, vault, 0)
	noErr(t, err)
	last, err := sync.DecodeHeadRecord(page.Records[len(page.Records)-1])
	noErr(t, err)
	shown, err := items.DecodeSignedHead(last.Head)
	noErr(t, err)
	h := shown.Head // bob's: the next one stands at the same position
	h.Seq, h.Prev, h.Author = h.Seq+1, &shown.HeadHash, bob.e.Author()
	rec := (&sync.HeadRecord{Head: itemsSignHead(t, bob.d.Identity(), h), Changes: []items.Triple{}}).Encode()
	c.n.srv.Add(harness.Inject(harness.Sel{Clients: []string{"alice"}, Op: harness.OpGetHeads, ID: vault}, -1, rec))
	_ = c.stops(t, f.alice, sync.ErrFork)
}

// TestRule_HD11_WithheldRemoval (04 HD-9, G7): as long as carol is not shown the removal, she accepts what bob writes:
// the stated limit. As soon as she sees it, the vault stops for her, and nothing is dropped silently.
func TestRule_HD11_WithheldRemoval(t *testing.T) {
	c := newCollusion(t)
	other := c.second()
	c.removes(t)
	writeSecret(t, c.bob, c.vault, logs.NewID(), "BOB", "after the removal")
	c.n.srv.Add(harness.Fork([]string{"carol"}, other))
	mustRead(t, c.carol, c.vault, 2)
	c.n.srv.Reset()
	c.headsFrom(c.carol, other)
	_ = c.stops(t, c.carol, sync.ErrFork)
	c.n.srv.Reset() // the honest chain does not hold what she accepted: she does not go back either
	if _, err := readVault(c.carol, c.vault); !errors.Is(err, sync.ErrRollback) {
		t.Fatalf("honest chain: %v", err)
	}
}

// blind stores every entry, whatever end it names: a server that does not compare.
type blind struct{ sync.Transport }

func (b blind) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	e.Head = logs.HeadBinding{}
	return b.Transport.AppendLog(ctx, id, e)
}

func (c *collusion) stores() {
	c.n.srv.Add(harness.Mutation{Name: "Blind", Sel: harness.Sel{Op: harness.OpAppendLog},
		Route: func(_ harness.Call, account logs.ID) sync.Transport { return blind{c.n.back.Session(account)} }})
}

// TestRule_HD11_CutHeads (04 HD-11, HD-12): the server shows alice a chain without carol's last head, so that her entry
// cuts it off. That is not prevented, but carol, who holds the head, is told both heads and the entry.
func TestRule_HD11_CutHeads(t *testing.T) {
	c := newCollusion(t)
	short := c.n.back.Clone()
	mustRead(t, c.carol, c.vault, 1)
	writeSecret(t, c.carol, c.vault, logs.NewID(), "CAROL", "cut off")
	c.headsFrom(c.alice, short)
	c.stores()
	c.removes(t)
	be := c.stops(t, c.carol, sync.ErrFork)
	if !be.Own || be.Head.Seq != be.Barrier.Head.Seq+1 || be.Barrier.Seq != uint64(vaultLen(c.n, c.vault)-2) {
		t.Fatalf("reported %+v", be)
	}
}

// TestRule_HD12_ForgedEnd: the server serves an end of the chain that no writer signed, or states another end than it
// serves, to have it named. Alice's client signs nothing without the confirmation of exactly that end, and never a
// release. An end that would cut off what she accepted, or whose number does not fit the records, is not even offered.
func TestRule_HD12_ForgedEnd(t *testing.T) {
	end := func(seq uint64) logs.HeadBinding { return logs.BindHead(logs.HeadRef{Seq: seq, Hash: logs.Hash{9}}) }
	for name, tc := range map[string]struct {
		forged  logs.HeadBinding
		edit    func(*harness.Payload)
		refused bool
	}{
		"record":     {forged: end(2), edit: func(p *harness.Payload) { p.Bytes = append(p.Bytes, []byte{1}) }},
		"stated":     {forged: end(1), edit: func(*harness.Payload) {}},
		"far ahead":  {forged: end(1 << 62), edit: func(p *harness.Payload) { p.Bytes = append(p.Bytes, []byte{1}) }, refused: true},
		"own number": {forged: end(0), edit: func(p *harness.Payload) { p.Bytes = p.Bytes[:1] }, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCollusion(t)
			mustRead(t, c.alice, c.vault, 1)
			mustRead(t, c.carol, c.vault, 1)
			writeSecret(t, c.carol, c.vault, logs.NewID(), "CAROL", "not accepted by alice yet")
			c.n.srv.Add(harness.Mutation{Name: "ForgedEnd", Sel: harness.Sel{Op: harness.OpGetHeads, ID: c.vault},
				Edit: func(_ harness.Call, p *harness.Payload) { tc.edit(p); p.End = tc.forged }})
			c.stores()
			before := vaultLen(c.n, c.vault)
			for _, op := range []func() error{
				func() error {
					_, err := c.alice.e.Revoke(c.n.ctx, c.alice.d, c.vault, []logs.ID{acctOf(c.bob)})
					return err
				},
				func() error { return c.alice.e.RotateVault(c.n.ctx, c.alice.d, c.vault) },
				func() error { _, err := c.alice.e.ReleasableVault(c.n.ctx, c.vault); return err },
			} {
				var be *sync.BrokenHeadsError
				err := op()
				if offered := errors.As(err, &be); err == nil || offered == tc.refused || offered && be.End != tc.forged {
					t.Fatalf("got %v", err)
				}
			}
			if got := vaultLen(c.n, c.vault); got != before {
				t.Fatalf("%d entries were sent", got-before)
			}
			c.alice.confirm = func(be *sync.BrokenHeadsError) bool { return be.End == tc.forged }
			c.alice.reopen()
			if _, err := c.alice.e.ReleasableVault(c.n.ctx, c.vault); err == nil {
				t.Fatal("a release asks for the confirmation")
			}
		})
	}
}

// TestRule_HD12_WithheldHead (03 FR-7, FR-8): bob resolves a fork of the vault log. Mallory, whom his branch had removed,
// wrote a head on the other one, which counts again with the resolution. The server shows it only after bob agreed to a
// list without it. No entry names an end that covers the head before he saw it.
func TestRule_HD12_WithheldHead(t *testing.T) {
	x := newLogFork(t, func(*logFork) {})
	writeSecret(t, x.mallory, x.vault, logs.NewID(), "MALLORY", "ruled out on bob's branch")
	x.appendMain(t, x.alice, logs.TypeAnchor, logs.VaultAnchorBody{})
	answered := false
	x.f.n.srv.Add(harness.Mutation{Name: "WithheldHead", Sel: harness.Sel{Op: harness.OpGetHeads, ID: x.vault},
		Edit: func(_ harness.Call, p *harness.Payload) {
			if !answered {
				p.Bytes = p.Bytes[:1]
				p.End = harness.EndOf(p.Bytes, p.End)
			}
		}})
	before := vaultLen(x.f.n, x.vault)
	var shown []sync.LogFork
	_, err := x.bob.e.ResolveLogFork(x.f.n.ctx, x.bob.d, x.id, func(fk sync.LogFork) bool {
		answered = true
		shown = append(shown, fk)
		return len(fk.Readmitted) == 0
	})
	if !errors.Is(err, sync.ErrDeclined) || len(shown) != 2 || len(shown[1].Readmitted) != 1 ||
		shown[1].Readmitted[0].Account != acctOf(x.mallory) || vaultLen(x.f.n, x.vault) != before {
		t.Fatalf("%v, shown %+v", err, shown)
	}
}

// before10 is a server that does not say that it compares head and chain (04 SY-10).
type before10 struct{ sync.Transport }

func (b before10) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	page, err := b.Transport.GetHeads(ctx, v, from)
	page.Binds = false
	return page, err
}

// TestRule_HD12_Downgrade (03 VL-12): the server claims to be too old for entries that name a head. Alice's client does
// not fall back to one without; if a member does after such an entry, every reader refuses it.
func TestRule_HD12_Downgrade(t *testing.T) {
	c := newCollusion(t)
	c.n.srv.Add(harness.Mutation{Name: "Before10", Sel: harness.Sel{Op: harness.OpGetHeads},
		Route: func(_ harness.Call, account logs.ID) sync.Transport { return before10{c.n.back.Session(account)} }})
	before, writes := vaultLen(c.n, c.vault), c.n.back.Writes()
	_, err := c.alice.e.Revoke(c.n.ctx, c.alice.d, c.vault, []logs.ID{acctOf(c.bob)})
	if !errors.Is(err, sync.ErrOldServer) || vaultLen(c.n, c.vault) != before || c.n.back.Writes() != writes {
		t.Fatalf("removal at an old server: %v, %d writes", err, c.n.back.Writes()-writes)
	}
	c.n.srv.Reset()
	c.removes(t)
	appendVaultEntry(t, c.n, c.vault, logs.TypeRevoke, logs.RevokeBody{Principal: acctOf(c.carol)}, c.alice.d.Identity(),
		acctOf(c.alice), c.alice.d.Log().Head())
	if _, err := readVault(c.carol, c.vault); !errors.Is(err, logs.ErrMalformed) {
		t.Fatalf("an entry without head after one with it: %v", err)
	}
}

// TestRule_VL11_Decreasing (03 VL-11): a malicious admin names an earlier head than the last entry did, to rule out what
// stands between them.
func TestRule_VL11_Decreasing(t *testing.T) {
	c := newCollusion(t)
	mustRead(t, c.carol, c.vault, 1)
	first := servedEnd(t, c.alice.transport(), c.vault)
	writeSecret(t, c.carol, c.vault, logs.NewID(), "CAROL", "to be ruled out")
	c.removes(t)
	appendVaultEntry(t, c.n, c.vault, logs.TypeRevoke, logs.RevokeBody{Principal: acctOf(c.carol), Head: first},
		c.alice.d.Identity(), acctOf(c.alice), c.alice.d.Log().Head())
	if _, err := readVault(c.carol, c.vault); !errors.Is(err, logs.ErrMalformed) {
		t.Fatalf("a decreasing head: %v", err)
	}
}

// TestRule_RV9_WriterCannotStay (05 RV-9): bob answers every step of his removal with one more head. The server is
// honest: it takes them until alice's client has taken his role, and the removal ends.
func TestRule_RV9_WriterCannotStay(t *testing.T) {
	c := newCollusion(t)
	took, refused := 0, 0
	c.n.srv.Add(harness.Mutation{Name: "Writer", Sel: harness.Sel{Clients: []string{"alice"}, ID: c.vault},
		Route: func(_ harness.Call, account logs.ID) sync.Transport {
			return c.n.back.Session(account)
		},
		Edit: func(call harness.Call, _ *harness.Payload) {
			if call.Op != harness.OpGetHeads && call.Op != harness.OpGetLog {
				return
			}
			st, err := c.bob.e.NextHead(c.vault, c.bob.d.Identity(), nil)
			noErr(t, err)
			if _, err := c.bob.e.WriteHead(c.n.ctx, c.vault, st, nil); err != nil {
				refused++
			} else {
				took++
			}
		}})
	c.removes(t)
	if took == 0 || refused == 0 {
		t.Fatalf("%d heads taken, %d refused", took, refused)
	}
	c.n.srv.Reset()
	mustRead(t, c.carol, c.vault, 1)
}

// TestRule_RV9_RoleWithoutEntry (05 RV-9, OI-342): bob is an admin and gives carol a role at the server without an entry.
// She loses it when alice removes him.
func TestRule_RV9_RoleWithoutEntry(t *testing.T) {
	f := newFamily(t)
	bob, carol := f.join(t, "bob", f.alice, f.alice), f.join(t, "carol", f.alice, f.alice)
	c := &collusion{n: f.n, alice: f.alice, bob: bob, vault: shareWith(t, f.alice, logs.RoleAdmin, bob)}
	at := f.alice.e.VaultLog(c.vault).Head().Seq
	noErr(t, c.n.back.Session(acctOf(bob)).SetVaultMember(bgCtx, c.vault, acctOf(carol), memserver.RoleAdmin, at))
	c.removes(t)
	if got := c.n.back.Role(c.vault, acctOf(carol)); got != "" {
		t.Fatalf("carol keeps the role %q", got)
	}
}
