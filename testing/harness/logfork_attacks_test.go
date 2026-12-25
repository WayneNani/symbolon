package harness_test

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// logFork is a vault of alice shared with bob (admin), mallory (admin; her keys are the attacker's), carol and dave
// (read); frank is a member of the org without access. The server shows bob and carol a branch A on which bob
// revokes mallory; everyone else stays on the main branch B, which the server keeps and serves to everyone again
// afterwards. build appends B's entries from the fork point f on (nil: alice grants frank read).
type logFork struct {
	f                                       *family
	alice, bob, mallory, carol, dave, frank *device
	vault                                   logs.ID
	id                                      logs.LogID
	abandoned                               *logs.Entry // A's entry at f: bob's revoke of mallory
}

func newLogFork(t *testing.T, build func(x *logFork)) *logFork {
	t.Helper()
	f := newFamily(t)
	x := &logFork{f: f, alice: f.alice}
	x.bob = f.join(t, "bob", f.alice, f.alice)
	x.mallory = f.join(t, "mallory", f.alice, f.alice)
	x.carol = f.join(t, "carol", f.alice, f.alice)
	x.dave = f.join(t, "dave", f.alice, f.alice)
	x.frank = f.join(t, "frank", f.alice, f.alice)
	x.vault = shareWith(t, f.alice, logs.RoleAdmin, x.bob, x.mallory)
	x.share(t, x.carol, logs.RoleRead)
	x.share(t, x.dave, logs.RoleRead)
	x.id = logs.LogID{Kind: logs.KindVault, ID: x.vault}
	for _, d := range []*device{x.bob, x.mallory, x.carol, x.dave} {
		mustRead(t, d, x.vault, 1)
	}
	f.n.srv.Add(harness.Fork([]string{"bob", "carol"}, f.n.back.Clone()))
	_, err := x.bob.e.Revoke(f.n.ctx, x.bob.d, x.vault, []logs.ID{acctOf(x.mallory)})
	noErr(t, err)
	mustRead(t, x.carol, x.vault, 1)
	f.n.srv.Reset()
	main := x.mainLog(t)
	for _, c := range x.carol.e.State().Copies {
		for _, b := range c.Entries {
			e, err := logs.Decode(b)
			noErr(t, err)
			if c.Log == x.id && e.Seq == uint64(len(main)) {
				x.abandoned = e
			}
		}
	}
	if build == nil {
		x.share(t, x.frank, logs.RoleRead)
		return x
	}
	build(x)
	return x
}

func (x *logFork) share(t *testing.T, d *device, role logs.Role) {
	t.Helper()
	noErr(t, x.alice.e.Grant(x.f.n.ctx, x.alice.d, x.vault, []sync.Share{{Account: acctOf(d), Role: role}}))
}

// mainLog returns the vault log of the main branch.
func (x *logFork) mainLog(t *testing.T) []*logs.Entry {
	t.Helper()
	raw, err := x.f.n.back.Session(acctOf(x.alice)).GetLog(x.f.n.ctx, x.id, 0)
	noErr(t, err)
	out := make([]*logs.Entry, 0, len(raw))
	for _, b := range raw {
		e, err := logs.Decode(b)
		noErr(t, err)
		out = append(out, e)
	}
	return out
}

// appendMain appends an entry signed by signer to the main branch through signer's session (an honest client the
// server deceived, or the attacker with stolen keys).
func (x *logFork) appendMain(t *testing.T, signer *device, typ string, body any) {
	t.Helper()
	main := x.mainLog(t)
	en := vaultEntryBy(t, x.vault, main[len(main)-1], signer, typ, body)
	noErr(t, x.f.n.back.Session(acctOf(signer)).AppendLog(x.f.n.ctx, x.id, sync.Append{Seq: en.Seq, Prev: en.Prev,
		Hash: en.Hash(), Bytes: en.Encode()}))
}

// rotateBody builds a rotate of signer on the main branch with an envelope reference for every other active
// principal (members validate the references only when they open their envelope).
func (x *logFork) rotateBody(t *testing.T, signer *device) logs.VaultRotateBody {
	t.Helper()
	noErr(t, x.alice.e.SyncVaultLog(x.f.n.ctx, x.vault))
	v := x.alice.e.VaultLog(x.vault)
	refs := []logs.EnvelopeRef{}
	for _, p := range v.Active() {
		if p.ID != acctOf(signer) {
			refs = append(refs, logs.EnvelopeRef{Principal: p.ID, Envelope: logs.Hash{1}})
		}
	}
	return logs.VaultRotateBody{Epoch: v.LastEpoch() + 1, TKCommit: logs.Hash{2}, Envelopes: refs,
		Head: servedEnd(t, signer.transport(), x.vault)}
}

func (x *logFork) resolveBy(t *testing.T, signer *device) {
	t.Helper()
	x.appendMain(t, signer, logs.TypeResolveFork, logs.VaultResolveForkBody{Abandoned: x.abandoned.Ref(),
		Head: servedEnd(t, signer.transport(), x.vault)})
}

func yesFork(sync.LogFork) bool { return true }

// TestRule_FR_LogFork (03 FR-6…FR-8, VL-10, 05 §5.1, OI-16; model M13): the server shows two members another branch
// of a shared vault's log. Both stop when the server's branch shows up and never switch on sync. Resolutions the
// attacker forges (signed by the admin the abandoned branch revoked, or by an admin only the kept branch has) and
// one that does not carry the revoke over (signed by an honest admin whom the server deceived; its rotation would
// seal the TK to the revoked admin) are refused. An honest resolution by the admin on the abandoned branch is
// accepted by the other member, and every member converges on one branch without the revoked admin.
func TestRule_FR_LogFork(t *testing.T) {
	t.Run("stop", func(t *testing.T) {
		x := newLogFork(t, nil)
		for _, d := range []*device{x.bob, x.carol} {
			before := d.e.State()
			_, err := readVault(d, x.vault)
			wantAny(t, d.name, err, sync.ErrFork, sync.ErrRollback)
			unchanged(t, d.name, before, d.e.State())
		}
		mustRead(t, x.dave, x.vault, 1)
		wantAny(t, "no resolution", x.carol.e.AcceptLogResolution(x.f.n.ctx, x.id, yesFork), logs.ErrFork)
	})
	forged := map[string]func(t *testing.T, x *logFork){
		"revoked admin": func(t *testing.T, x *logFork) {
			x.appendMain(t, x.alice, logs.TypeAnchor, logs.AnchorBody{})
			x.resolveBy(t, x.mallory)
			x.appendMain(t, x.mallory, logs.TypeRotate, x.rotateBody(t, x.mallory))
		},
		"admin only on B": func(t *testing.T, x *logFork) {
			x.share(t, x.frank, logs.RoleAdmin)
			mustRead(t, x.frank, x.vault, 1)
			x.resolveBy(t, x.frank)
			x.appendMain(t, x.frank, logs.TypeRevoke, logs.RevokeBody{Principal: acctOf(x.mallory),
				Head: servedEnd(t, x.frank.transport(), x.vault)})
			x.appendMain(t, x.frank, logs.TypeRotate, x.rotateBody(t, x.frank))
		},
		"removal undone": func(t *testing.T, x *logFork) {
			x.appendMain(t, x.alice, logs.TypeAnchor, logs.AnchorBody{})
			x.resolveBy(t, x.alice)
			x.appendMain(t, x.alice, logs.TypeRotate, x.rotateBody(t, x.alice))
		},
	}
	for name, build := range forged {
		t.Run(name, func(t *testing.T) {
			x := newLogFork(t, func(x *logFork) { build(t, x) })
			before := x.carol.e.State()
			err := x.carol.e.AcceptLogResolution(x.f.n.ctx, x.id, yesFork)
			wantAny(t, name, err, logs.ErrFork)
			var re *logs.RuleError
			if !errors.As(err, &re) || re.Rule != "FR-8" {
				t.Fatalf("refused by %v", err)
			}
			unchanged(t, name, before, x.carol.e.State())
			_, err = readVault(x.carol, x.vault)
			wantAny(t, "sync after the refusal", err, sync.ErrFork, sync.ErrRollback)
		})
	}
	t.Run("honest", func(t *testing.T) {
		x := newLogFork(t, nil)
		q, err := x.bob.e.ResolveLogFork(x.f.n.ctx, x.bob.d, x.id, func(f sync.LogFork) bool {
			return len(f.Carry.Roles) == 1 && f.Carry.Roles[0].Account == acctOf(x.mallory)
		})
		noErr(t, err)
		if !q.Appended {
			t.Fatalf("%+v", q)
		}
		noErr(t, x.carol.e.AcceptLogResolution(x.f.n.ctx, x.id, yesFork))
		for _, d := range []*device{x.alice, x.bob, x.carol, x.dave, x.frank} {
			mustRead(t, d, x.vault, 1)
		}
		mark := func(d *device) sync.LogRef {
			for _, h := range d.e.State().Logs.Vaults {
				if h.ID == x.vault {
					return h.HWM
				}
			}
			return sync.LogRef{}
		}
		for _, d := range []*device{x.bob, x.carol, x.dave, x.frank} {
			if mark(d) != mark(x.alice) {
				t.Fatalf("%s did not converge", d.name)
			}
		}
		if _, err := readVault(x.mallory, x.vault); err == nil {
			t.Fatal("the revoked admin still reads the vault")
		}
	})
}

// TestRule_FR_OwnSuffixAfterSwitch (03 FR-9, FR-10, OI-65; model M13 D1, S4): the server shows alice's phone a
// branch of her account log on which the phone removes a recovery code, rotates and re-anchors the vault she
// shares with bob (admin). Alice's laptop resolves the account fork on the main branch. After the phone accepts the
// resolution, a sync drops the phone's own re-anchoring and the phone continues; when bob signed an entry on top of
// it on the phone's branch, the suffix is not the phone's alone and the vault stays stopped.
func TestRule_FR_OwnSuffixAfterSwitch(t *testing.T) {
	for _, bobOnTop := range []bool{false, true} {
		f := newFamily(t)
		x := f.alice
		ctx := f.n.ctx
		codes, out, err := x.d.AddRecoveryCodes()
		noErr(t, err)
		noErr(t, x.e.Publish(ctx, out))
		bob := f.join(t, "bob", x, x)
		v := shareWith(t, x, logs.RoleAdmin, bob)
		y := x.pair("phone")
		mustRead(t, y, v, 1)
		mustRead(t, bob, v, 1)
		f.n.srv.Add(harness.Fork([]string{"phone", "bob"}, f.n.back.Clone()))
		var rc logs.ID
		for _, au := range y.d.Log().Authorities() {
			if au.Kind == logs.AuthorityRecovery {
				rc = au.ID
			}
		}
		out, err = y.d.RemoveAndRotate(logs.ReasonRemoval, y.e.VaultLog(y.vault), rc)
		noErr(t, err)
		noErr(t, y.e.Publish(ctx, out))
		_, err = y.e.LoadKeyring(ctx, y.d)
		noErr(t, err)
		noErr(t, y.e.RotateVault(ctx, y.d, v))
		mustRead(t, y, v, 1)
		branchA := y.d.Log().Entries()
		if bobOnTop {
			mustRead(t, bob, v, 1)
			noErr(t, bob.e.RotateVault(ctx, bob.d, v))
			mustRead(t, y, v, 1)
		}
		f.n.srv.Reset()
		out, err = x.d.AddCredential([]byte("x"), "x")
		noErr(t, err)
		noErr(t, x.e.Publish(ctx, out))
		envs := account.Envelopes{}
		for _, au := range x.d.Log().Authorities() {
			kid := au.Kid()
			got, err := x.transport().GetEnvelopes(ctx, kid[:], 0)
			noErr(t, err)
			for _, env := range got {
				en, _ := x.d.Log().Entry(*env.LogSeq)
				envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: kid}] = env.Payload
			}
		}
		_, err = x.e.LoadKeyring(ctx, x.d)
		noErr(t, err)
		out, err = x.d.ResolveFork(account.ResolveParams{Keep: x.d.Log().Entries(), Abandon: branchA[len(branchA)-2].Ref(),
			Code: codes[3], Envelopes: envs, Abandoned: branchA, Personal: x.e.VaultLog(x.vault)})
		noErr(t, err)
		noErr(t, x.e.Publish(ctx, out))
		_, err = x.e.LoadKeyring(ctx, x.d)
		noErr(t, err)
		noErr(t, x.e.RotateVault(ctx, x.d, v))
		writeSecret(t, x, v, logs.NewID(), "ANCHOR", "x") // a head by the new identity (AN-2)

		noErr(t, y.e.AcceptResolution(ctx, y.d, func(sync.Fork) bool { return true }))
		_, err = y.e.LoadKeyring(ctx, y.d)
		noErr(t, err)
		if bobOnTop {
			before := y.e.State()
			_, err := readVault(y, v)
			wantAny(t, "another account on top", err, sync.ErrFork, sync.ErrRollback)
			if len(y.e.Dropped()) != 1 { // the personal vault only
				t.Fatalf("dropped %+v", y.e.Dropped())
			}
			unchanged(t, "another account on top", before, y.e.State())
			continue
		}
		mustRead(t, y, v, 2)
		if d := y.e.Dropped(); len(d) != 2 || d[1].Log.ID != v {
			t.Fatalf("dropped %+v", d)
		}
	}
}
