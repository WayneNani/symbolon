package harness_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// TestRule_FR_LogForkRestrictions (03 FR-7, FR-8 (iv), 15 BG-2, T7; 06 "fork resolution drops a restriction that
// is not a role"): carol, the responder of a break-glass setup, has filed a request. The server shows bob a branch
// of his own on which he vetoes (end-breakglass) and keeps alice on the main branch, where she grants dave. A
// resolution of the main branch without the veto (signed with alice's keys: a deceived or older client) would make
// the setup active again for bob's client, which saw the veto, and let it release carol's request. Bob's device
// refuses it and stays stopped; his own resolution carries the veto over; afterwards no admin client releases the
// request and carol reads nothing.
func TestRule_FR_LogForkRestrictions(t *testing.T) {
	tm := newTeam(t)
	n, a, b, c := tm.n, tm.alice, tm.bob, tm.carol
	ctx := n.ctx
	id := logs.LogID{Kind: logs.KindVault, ID: tm.vault}
	noErr(t, a.e.Grant(ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(b), Role: logs.RoleAdmin}}))
	noErr(t, a.e.SetupBreakGlass(ctx, a.d, tm.vault, acctOf(c), logs.RoleRead, 600, 900))
	tm.request(t, c, access.ModeBreakGlass, logs.RoleRead)
	_, err := b.e.AccessRequests(ctx, b.ac(), tm.vault) // bob's first sight
	noErr(t, err)
	n.srv.Add(harness.Fork([]string{"bob"}, n.back.Clone()))
	noErr(t, b.e.EndBreakGlass(ctx, b.d, tm.vault, acctOf(c)))
	n.srv.Reset()
	noErr(t, a.e.Grant(ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(tm.dave), Role: logs.RoleRead}}))
	_, err = readVault(b, tm.vault)
	wantAny(t, "bob on his branch", err, sync.ErrFork, sync.ErrRollback)
	f, err := b.e.LogForkOf(ctx, id)
	noErr(t, err)
	if !slices.Equal(f.Ended, []logs.ID{acctOf(c)}) || !slices.Equal(f.Carry.Ended, []logs.ID{acctOf(c)}) ||
		len(f.Abandoned) != 1 || f.Abandoned[0].Type != logs.TypeEndBreakGlass || len(f.Reduced) != 0 {
		t.Fatalf("fork view %+v", f)
	}

	// The forged resolution: a resolve-fork on the main branch without the veto.
	raw, err := n.back.Session(acctOf(a)).GetLog(ctx, id, 0)
	noErr(t, err)
	last, err := logs.Decode(raw[len(raw)-1])
	noErr(t, err)
	al, h := a.d.Log(), last.Hash()
	d := logs.Draft{Log: id, Seq: last.Seq + 1, Prev: &h, OrgRef: last.OrgRef, Type: logs.TypeResolveFork,
		Body:    logs.VaultResolveForkBody{Abandoned: f.Own.Ref(), Head: servedEnd(t, a.transport(), tm.vault)},
		Signers: []logs.Signer{{Account: al.Account(), Ref: al.Head()}}}
	en, err := logs.NewEntry(d)
	noErr(t, err)
	en = en.Sign(a.d.Identity())
	noErr(t, n.back.Session(acctOf(a)).AppendLog(ctx, id, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(),
		Bytes: en.Encode()}))
	before := b.e.State()
	err = b.e.AcceptLogResolution(ctx, id, func(sync.LogFork) bool { return true })
	wantAny(t, "resolution without the veto", err, logs.ErrFork)
	var re *logs.RuleError
	if !errors.As(err, &re) || re.Rule != "FR-8" {
		t.Fatalf("refused by %v", err)
	}
	unchanged(t, "bob", before, b.e.State())
	n.clock += 600
	_, err = b.e.ReleaseBreakGlass(ctx, b.d, b.ac(), tm.vault)
	wantAny(t, "release on a stopped log", err, sync.ErrFork, sync.ErrRollback)

	// Bob's own resolution carries the veto over; no client releases the request afterwards.
	q, err := b.e.ResolveLogFork(ctx, b.d, id, func(f sync.LogFork) bool {
		return slices.Equal(f.Carry.Ended, []logs.ID{acctOf(c)})
	})
	noErr(t, err)
	if !q.Appended {
		t.Fatalf("outcome %+v", q)
	}
	n.clock += 600
	for _, x := range []*device{a, b} {
		rel, err := x.e.ReleaseBreakGlass(ctx, x.d, x.ac(), tm.vault)
		noErr(t, err)
		if len(rel) != 0 {
			t.Fatalf("%s released %+v", x.name, rel)
		}
		if _, ok := x.e.VaultLog(tm.vault).BreakGlass(acctOf(c)); ok {
			t.Fatalf("%s: the vetoed setup is active", x.name)
		}
	}
	if _, err := readVault(c, tm.vault); err == nil {
		t.Fatal("the vetoed responder reads the vault")
	}
}
