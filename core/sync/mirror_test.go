package sync_test

import (
	"context"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// noted records the log positions that a device states to the server.
type noted struct {
	sync.Transport
	roles []statedRole
	heads []sync.HeadAppend
	list  []sync.Membership // what the server lists as members, nil: the truth
	fail  string            // the role whose change does not reach the server once
}

type statedRole struct {
	account logs.ID
	role    string
	at      uint64
}

func (n *noted) SetVaultMember(ctx context.Context, v, account logs.ID, role string, logSeq uint64) error {
	n.roles = append(n.roles, statedRole{account, role, logSeq})
	if n.fail == role+"!" {
		n.fail = ""
		return errBoom
	}
	return n.Transport.SetVaultMember(ctx, v, account, role, logSeq)
}

func (n *noted) ListVaultMembers(ctx context.Context, v logs.ID) ([]sync.Membership, error) {
	if n.list != nil {
		return slices.Clone(n.list), nil
	}
	return n.Transport.ListVaultMembers(ctx, v)
}

func (n *noted) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	n.heads = append(n.heads, h)
	return n.Transport.PutHead(ctx, v, h)
}

func (x *dev) withNotes() *noted {
	n := &noted{Transport: x.tr}
	x.tr = n
	x.reopen()
	return n
}

// TestRule_RV9_StatedPositions: a grant states the last entry before its own, since the mirror comes first (SH-9), and its own after it; a
// removal states the last entry when it takes the right to write, before its own entries, and the last of these after
// them; a follow-up that Resume performs states the end of the copy that decided it. A head states the
// position it names.
func TestRule_RV9_StatedPositions(t *testing.T) {
	f := newFam(t)
	a, b := f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	n := a.withNotes()
	a.mustRead(t, v, 1)
	before := a.e.VaultLog(v).Head().Seq
	a.grant(t, v, logs.RoleWrite, b)
	stated := []statedRole{{acct(b), "write", before}, {acct(b), "write", before + 1}}
	if !slices.Equal(n.roles, stated) {
		t.Fatalf("grant states %v, want %v", n.roles, stated)
	}

	a.mustRead(t, v, 1)
	a.writeIn(v, logs.NewID(), login("after the grant"))
	if h := n.heads[len(n.heads)-1]; h.LogSeq != a.e.VaultLog(v).Head().Seq || h.LogSeq != before+1 {
		t.Fatalf("the head states %d, the log ends at %d", h.LogSeq, a.e.VaultLog(v).Head().Seq)
	}

	n.roles, n.fail = nil, "!" // the removal's follow-up is lost
	_, err := a.e.Revoke(f.w.ctx, a.d, v, []logs.ID{acct(b)})
	want(t, err, errBoom)
	end := before + 3 // the revoke and its rotate
	if got := a.e.VaultLog(v).Head().Seq; got != end {
		t.Fatalf("the log ends at %d, want %d", got, end)
	}
	_, err = a.e.Resume(f.w.ctx)
	ok(t, err)
	stated = []statedRole{{acct(b), "read", before + 1}, {acct(b), "", end}, {acct(b), "", end}, {acct(a), "admin", end}}
	if !slices.Equal(n.roles, stated) {
		t.Fatalf("removal states %v, want %v", n.roles, stated)
	}
	if f.member(b, v) || len(a.e.Outbox()) != 0 {
		t.Fatalf("member %v, %d follow-ups", f.member(b, v), len(a.e.Outbox()))
	}
}

// TestRule_RV9_OtherAdmin: another admin changes the role of the same account between a removal's entries and its
// follow-up. The server keeps the later role, the removal is not run again, and Resume settles the mirror by the log.
func TestRule_RV9_OtherAdmin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		breaks bool // the other admin's grant does not reach the log
		member bool // bob in the end
	}{
		{"grants again", false, true},
		{"raises the mirror for a grant that never lands", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFam(t)
			a, b, c := f.a, f.join(t, "bob"), f.join(t, "carol")
			v := a.sharedVault(t)
			a.grant(t, v, logs.RoleAdmin, b, c)
			c.mustRead(t, v, 1)
			fl := a.withFaults(nil)
			a.mustRead(t, v, 1)
			appended := false
			fl.hook = func(op string, _ logs.ID) error {
				appended = appended || op == "AppendLog"
				if op != "SetVaultMember" || !appended {
					return nil
				}
				fl.hook = nil
				c.mustRead(t, v, 1)
				if tc.breaks {
					c.withFaults(failOn("AppendLog"))
					c.mustRead(t, v, 1)
				}
				err := c.e.Grant(f.w.ctx, c.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}})
				if tc.breaks {
					want(t, err, errBoom)
					return nil
				}
				ok(t, err)
				return nil
			}
			_, err := a.e.Revoke(f.w.ctx, a.d, v, []logs.ID{acct(b)})
			if tc.breaks {
				ok(t, err) // both name the same last entry: the mirror follows the log
			} else {
				want(t, err, sync.ErrMirror)
			}
			if n := f.rotates(t, v); n != 1 {
				t.Fatalf("%d rotates: the removal ran again", n)
			}
			if f.member(b, v) != tc.member || (len(a.e.Outbox()) != 0) != tc.member {
				t.Fatalf("member %v, %d follow-ups after the refusal", f.member(b, v), len(a.e.Outbox()))
			}
			_, err = a.e.Resume(f.w.ctx)
			ok(t, err)
			if f.member(b, v) != tc.member || len(a.e.Outbox()) != 0 {
				t.Fatalf("member %v, want %v; %d follow-ups", f.member(b, v), tc.member, len(a.e.Outbox()))
			}
			if !tc.member {
				c.reopen()
				_, err := c.e.Resume(f.w.ctx) // and carol's client takes back what it raised
				ok(t, err)
				if f.member(b, v) || slices.ContainsFunc(c.e.Outbox(), func(f sync.Followup) bool { return f.Kind == sync.FollowVaultMirror }) {
					t.Fatalf("member %v, follow-ups of carol %+v", f.member(b, v), c.e.Outbox())
				}
				return
			}
			if _, err := b.e.LoadVaultKeys(f.w.ctx, b.d, v); err != nil {
				t.Fatalf("bob after the second grant: %v", err)
			}
			if _, err := b.e.Keys().TK(items.ID(v), 1); err != nil {
				t.Fatalf("bob's key: %v", err)
			}
		})
	}
}

// TestEnvelopeAfterResetRole (RV-9, SH-9): the server takes an envelope only for an account with a role. Another admin
// settles the mirror while a grant is under way, for the same log position, so the grantee has none any more: the role is
// set again, and the envelope arrives.
func TestEnvelopeAfterResetRole(t *testing.T) {
	for _, op := range []string{"AppendLog", "PutVaultEnvelope"} {
		f := newFam(t)
		w, a, b := f.w, f.a, f.join(t, "bob")
		v := a.sharedVault(t)
		fl := a.withFaults(nil)
		a.mustRead(t, v, 1)
		fl.hook = during(op, func() { w.srv.SetRole(v, acct(b), "") })
		ok(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleWrite}}))
		if left := a.e.Outbox(); len(left) != 0 {
			t.Fatalf("%s: follow-ups %+v", op, left)
		}
		a.agrees(t, v, a, b)
		b.mustRead(t, v, 1)
	}
}

// TestEnvelopeAfterOldLog (RV-9): the server stores a grant but shows the log without it, also to the next run, which
// takes the role back. Once the server shows the log again, the grant is completed. A role that cannot be set stops it.
func TestEnvelopeAfterOldLog(t *testing.T) {
	f := newFam(t)
	w, a, b := f.w, f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	n := a.e.VaultLog(v).Len()
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id != vaultID(v) {
			return out
		}
		return upTo(t, out, n)
	}})
	a.mustRead(t, v, 1)
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleWrite}}), sync.ErrNotStored)
	_, err := a.e.Resume(w.ctx)
	ok(t, err)
	if got := w.srv.Role(v, acct(b)); got != "" {
		t.Fatalf("role %q", got)
	}
	a.withFaults(failOn("SetVaultMember"))
	_, err = a.e.Resume(w.ctx)
	want(t, err, errBoom)
	a.reopen()
	_, err = a.e.Resume(w.ctx)
	ok(t, err)
	if left := a.e.Outbox(); len(left) != 0 {
		t.Fatalf("follow-ups %+v", left)
	}
	a.agrees(t, v, a, b)
	b.mustRead(t, v, 1)
}

// TestEnvelopeRefused (SH-9): a server that goes on refusing an envelope leaves it pending, with those after it; the roles
// are settled.
func TestEnvelopeRefused(t *testing.T) {
	f := newFam(t)
	w, a, b, c := f.w, f.a, f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	fl := a.withFaults(nil)
	a.mustRead(t, v, 1)
	sent := 0
	fl.hook = func(op string, _ logs.ID) error {
		if op != "PutVaultEnvelope" {
			return nil
		}
		sent++
		return sync.ErrForbidden
	}
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}, {Account: acct(c), Role: logs.RoleRead}}),
		sync.ErrForbidden)
	sent = 0
	n, err := a.e.Resume(w.ctx)
	want(t, err, sync.ErrForbidden)
	if n != 2 || sent != 2 || len(a.e.Outbox()) != 2 { // bob's envelope twice, carol's not
		t.Fatalf("%d performed, %d envelopes sent, left %+v", n, sent, a.e.Outbox())
	}
	fl.hook = nil
	_, err = a.e.Resume(w.ctx)
	ok(t, err)
	b.mustRead(t, v, 1)
	c.mustRead(t, v, 1)
}
