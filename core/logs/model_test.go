package logs

import (
	"fmt"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

// refModel is the reference state machine of the account log (03 §4) used by the model-based test: it knows which
// authorities exist with which kind and whether they are active, the epoch, the pending flag and the login-only
// credentials, and decides validity of each operation independently of the implementation.
type refModel struct {
	kind    map[string]AuthorityKind
	active  map[string]bool
	order   []string
	epoch   uint64
	pending bool
	creds   map[string]bool
}

func (m *refModel) devicesExcept(x string) int {
	n := 0
	for _, a := range m.order {
		if a != x && m.active[a] && m.kind[a] == AuthorityDevice {
			n++
		}
	}
	return n
}

// TestModel_AccountReplay compares AccountLog.Append with refModel on random sequences of honest operations and
// manipulations (wrong signer, removed signer, replayed entry, forged signature). Accepted entries must change the
// state exactly as the model does; rejected entries must leave the copy unchanged (spec/harness.md).
func TestModel_AccountReplay(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		a := newAcct(t, 1000)
		l := a.replay()
		m := &refModel{kind: map[string]AuthorityKind{"d0": AuthorityDevice}, active: map[string]bool{"d0": true},
			order: []string{"d0"}, creds: map[string]bool{}}
		kinds := []AuthorityKind{AuthorityDevice, AuthorityPasskey, AuthorityRecovery}
		steps := rapid.IntRange(1, 12).Draw(rt, "steps")
		for i := range steps {
			signer := rapid.SampledFrom(m.order).Draw(rt, "signer")
			op := rapid.IntRange(0, 7).Draw(rt, "op")
			var e *Entry
			var valid bool
			var apply func()
			switch op {
			case 0: // add authority
				name := fmt.Sprintf("a%d", i)
				k := rapid.SampledFrom(kinds).Draw(rt, "kind")
				rec := a.newAuthority(name, k)
				e = a.next(TypeAddAuthority, AddAuthorityBody{Authority: rec}).Sign(a.keys[signer])
				valid = !m.pending && m.active[signer]
				apply = func() { m.kind[name], m.active[name] = k, true; m.order = append(m.order, name) }
			case 1: // remove authority
				target := rapid.SampledFrom(m.order).Draw(rt, "target")
				e = a.next(TypeRemoveAuthority, RemoveAuthorityBody{Authority: a.ids[target]}).Sign(a.keys[signer])
				valid = m.active[signer] && signer != target && m.active[target] && m.devicesExcept(target) > 0
				apply = func() { m.active[target] = false; m.pending = true }
			case 2: // rotate
				b, nid := a.rotateBody(ReasonScheduled)
				e = a.next(TypeRotate, b).Sign(a.keys[signer], nid)
				valid = m.active[signer] && m.kind[signer] == AuthorityDevice
				apply = func() { m.epoch++; m.pending = false; a.idents = append(a.idents, nid); a.epoch++; a.personal++ }
			case 3, 4: // add or remove a login-only credential
				c := rapid.SampledFrom([]string{"c1", "c2"}).Draw(rt, "cred")
				if op == 3 {
					e = a.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte(c), Name: nameCT}).Sign(a.keys[signer])
					valid = !m.pending && m.active[signer] && !m.creds[c]
					apply = func() { m.creds[c] = true }
				} else {
					e = a.next(TypeRemoveCredential, RemoveCredentialBody{CredentialID: []byte(c)}).Sign(a.keys[signer])
					valid = !m.pending && m.active[signer] && m.creds[c]
					apply = func() { delete(m.creds, c) }
				}
			case 5: // replay of an earlier entry
				e = a.entries[rapid.IntRange(0, len(a.entries)-1).Draw(rt, "old")]
			case 6: // forged signature: right kid, signature over another entry
				good := a.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte("c9"), Name: nameCT})
				e = good.WithSigs(a.next(TypeAnchor, AnchorBody{}).Sign(a.keys[signer]).Sigs)
			case 7: // signature by a key that was never an authority
				e = a.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte("c8"), Name: nameCT}).Sign(key(1999))
			}
			n := l.Len()
			err := l.Append(e)
			if valid {
				if err != nil {
					rt.Fatalf("step %d op %d: valid entry rejected: %v", i, op, err)
				}
				apply()
				a.push(e)
			} else {
				if err == nil {
					rt.Fatalf("step %d op %d: invalid entry accepted", i, op)
				}
				if l.Len() != n {
					rt.Fatalf("rejected entry changed the copy")
				}
			}
			check(rt, l, m, a)
		}
		// Replaying the accepted entries from genesis yields the same state (determinism).
		l2, err := ReplayAccount(a.id, a.entries)
		if err != nil || l2.Head() != l.Head() {
			rt.Fatalf("replay differs: %v", err)
		}
	})
}

func check(rt *rapid.T, l *AccountLog, m *refModel, a *acct) {
	if l.PendingRotation() != m.pending {
		rt.Fatalf("pending %v, model %v", l.PendingRotation(), m.pending)
	}
	if l.Epoch().Epoch != m.epoch {
		rt.Fatalf("epoch %d, model %d", l.Epoch().Epoch, m.epoch)
	}
	var got, want []string
	for _, au := range l.Authorities() {
		if !au.Removed {
			got = append(got, au.ID.String())
		}
	}
	for _, n := range m.order {
		if m.active[n] {
			want = append(want, a.ids[n].String())
		}
	}
	if !slices.Equal(got, want) {
		rt.Fatalf("active authorities differ")
	}
	if len(l.Credentials()) != len(m.creds) {
		rt.Fatalf("credentials differ")
	}
}

// TestModel_VaultReplay compares VaultLog.Append with a reference model of roles and epochs (03 §5) on random
// grants, role changes, revocations and rotations by random signers.
func TestModel_VaultReplay(t *testing.T) {
	names := []string{"alice", "bob", "carol", "dave"}
	rapid.Check(t, func(rt *rapid.T) {
		w := newWorld(t, KindVault, names...)
		w.vaultGenesis("alice", VaultShared)
		v := w.vault()
		role := map[string]Role{"alice": RoleAdmin}
		epoch := uint64(0)
		roles := []Role{RoleRead, RoleWrite, RoleAdmin}
		admins := func(except string) int {
			n := 0
			for k, r := range role {
				if k != except && r == RoleAdmin {
					n++
				}
			}
			return n
		}
		for i := range rapid.IntRange(1, 10).Draw(rt, "steps") {
			signer := rapid.SampledFrom(names).Draw(rt, "signer")
			target := rapid.SampledFrom(names).Draw(rt, "target")
			r := rapid.SampledFrom(roles).Draw(rt, "role")
			isAdmin := role[signer] == RoleAdmin
			var e *Entry
			var valid bool
			var apply func()
			switch rapid.IntRange(0, 3).Draw(rt, "op") {
			case 0:
				e = w.draft(TypeGrant, w.grantBody(target, r, epoch), signer)
				valid = isAdmin && role[target] == RoleNone
				apply = func() { role[target] = r }
			case 1:
				e = w.draft(TypeSetRole, VaultSetRoleBody{Principal: w.accts[target].id, Role: r}, signer)
				valid = isAdmin && role[target] != RoleNone && (r == RoleAdmin || admins(target) > 0)
				apply = func() { role[target] = r }
			case 2:
				e = w.draft(TypeRevoke, RevokeBody{Principal: w.accts[target].id}, signer)
				valid = isAdmin && role[target] != RoleNone && admins(target) > 0
				apply = func() { delete(role, target) }
			case 3:
				var envs []EnvelopeRef
				for _, p := range v.Principals() {
					if p.ID != w.accts[signer].id {
						envs = append(envs, EnvelopeRef{Principal: p.ID})
					}
				}
				if envs == nil {
					envs = []EnvelopeRef{}
				}
				e = w.draft(TypeRotate, VaultRotateBody{Epoch: epoch + 1, Envelopes: envs}, signer)
				valid = isAdmin
				apply = func() { epoch++ }
			}
			n := v.Len()
			err := v.Append(e)
			if valid != (err == nil) {
				rt.Fatalf("step %d: valid=%v err=%v", i, valid, err)
			}
			if err != nil {
				if v.Len() != n {
					rt.Fatalf("rejected entry changed the copy")
				}
				continue
			}
			apply()
			w.entries = append(w.entries, e)
			if v.Epoch() != epoch {
				rt.Fatalf("epoch %d, model %d", v.Epoch(), epoch)
			}
			for _, nm := range names {
				if got, _ := v.RoleAt(w.accts[nm].id, v.Head()); got != role[nm] {
					rt.Fatalf("role of %s: %q, model %q", nm, got, role[nm])
				}
			}
		}
	})
}
