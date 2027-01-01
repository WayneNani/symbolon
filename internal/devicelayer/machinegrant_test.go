package devicelayer

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// serverDesk is a machineDesk whose calls reach the server.
type serverDesk struct {
	machineDesk
	w      *world
	answer VaultAnswer
}

func (m *serverDesk) RegisterMachine(ctx context.Context, id logs.ID, b *crypto.Bundle) error {
	m.w.srv.RegisterAgent(id, m.w.d.Log().Account(), b)
	return m.machineDesk.RegisterMachine(ctx, id, b)
}

func (m *serverDesk) GrantMachine(ctx context.Context, vault, id logs.ID) error {
	if err := m.machineDesk.GrantMachine(ctx, vault, id); err != nil {
		return err
	}
	m.w.srv.SetRole(vault, id, memserver.RoleRead)
	return nil
}

func (m *serverDesk) CompleteMachineRequest(_ context.Context, _ logs.ID, answer []byte) error {
	must(m.w.t, cbor.Unmarshal(answer, &m.answer))
	return m.call("complete")
}

// TestGrantVault (05 MA-5): nothing happens before the fingerprint matches; a grant that broke off is replaced while the
// machine waits, and only then.
func TestGrantVault(t *testing.T) {
	w := newWorld(t)
	s, r := w.session(), asking(t, "broker")
	desk := &serverDesk{w: w}
	g := VaultGrant{Request: r, Typed: "x", Vault: w.secrets, Name: "broker", Waits: true, Now: w.now}
	log := func() *logs.VaultLog { return w.eng.VaultLog(w.secrets) }
	if err := s.GrantVault(w.ctx, desk, g); err == nil || len(desk.calls) != 0 {
		t.Fatalf("a wrong fingerprint: %v %v", err, desk.calls)
	}
	g.Typed = r.Fingerprint()
	desk.fail = "register"
	if err := s.GrantVault(w.ctx, desk, g); err == nil || len(Readers(log())) != 0 {
		t.Fatalf("not registered: %v", err)
	}
	desk.fail = ""
	shared := g
	shared.Vault = w.shared
	if err := s.GrantVault(w.ctx, desk, shared); err == nil {
		t.Fatal("a vault with others (MA-6)")
	}
	desk.fail, desk.calls = "grant", nil
	if err := s.GrantVault(w.ctx, desk, g); err == nil || !reads(log(), r.Machine) || len(w.srv.MachineEnvelopes(w.secrets, r.Machine)) != 0 {
		t.Fatalf("broken off after the entry: %v", err)
	}
	desk.fail, desk.calls = "", nil
	w.tr.fail["PutMachineEnvelope"] = errors.New("no envelope")
	if err := s.GrantVault(w.ctx, desk, g); err == nil || slices.Contains(desk.calls, "complete") {
		t.Fatalf("answered without the envelope: %v %v", err, desk.calls)
	}
	clear(w.tr.fail)
	epoch := log().Epoch()
	desk.calls = nil
	must(t, s.GrantVault(w.ctx, desk, g))
	if !slices.Equal(desk.calls, []string{"register", "grant", "complete"}) || desk.answer.Vault != w.secrets {
		t.Fatalf("%v %v", desk.calls, desk.answer)
	}
	if n := len(w.srv.MachineEnvelopes(w.secrets, r.Machine)); n != 1 || log().Epoch() != epoch+1 {
		t.Fatalf("%d envelopes, epoch %d after %d", n, log().Epoch(), epoch)
	}
	g.Waits, desk.calls = false, nil
	if err := s.GrantVault(w.ctx, desk, g); !errors.Is(err, ErrMachineReads) || slices.Contains(desk.calls, "grant") {
		t.Fatalf("again: %v %v", err, desk.calls)
	}

	// A machine that does not wait any more gets another vault without an answer.
	other := asking(t, "other")
	g.Request, g.Typed, desk.calls = other, other.Fingerprint(), nil
	must(t, s.GrantVault(w.ctx, desk, g))
	if !slices.Equal(desk.calls, []string{"register", "grant"}) || len(w.srv.MachineEnvelopes(w.secrets, other.Machine)) != 1 {
		t.Fatalf("not waiting: %v", desk.calls)
	}
	if got := Readers(log()); len(got) != 2 {
		t.Fatalf("readers %v", got)
	}
}

// TestGrantVaultRefused: a vault whose keys this device lacks, or an error of the pin or the log, grants nothing.
func TestGrantVaultRefused(t *testing.T) {
	w := newWorld(t)
	s, r := w.session(), asking(t, "broker")
	desk := &serverDesk{w: w}
	g := VaultGrant{Request: r, Typed: r.Fingerprint(), Vault: logs.NewID(), Name: "broker", Waits: true, Now: w.now}
	_, want := w.eng.Keys().TK(items.ID(g.Vault), 0)
	if err := s.GrantVault(w.ctx, desk, g); err == nil || !errors.Is(err, want) {
		t.Fatalf("an unknown vault: %v", err)
	}
	other := asking(t, "other")
	g.Vault = w.secrets
	g.Request = &machine.Request{Machine: r.Machine, Bundle: other.Bundle, Name: "broker"}
	g.Typed = other.Fingerprint()
	if s.GrantVault(w.ctx, desk, g) == nil || len(Readers(w.eng.VaultLog(w.secrets))) != 0 {
		t.Fatal("another key for a pinned machine")
	}
	if slices.Contains(desk.calls, "grant") {
		t.Fatalf("%v", desk.calls)
	}
}

// TestGrantVaultFaults: whatever call fails, the grant says so, goes no further, and can be repeated while the machine waits.
func TestGrantVaultFaults(t *testing.T) {
	w := newWorld(t)
	s, r := w.session(), asking(t, "broker")
	desk := &serverDesk{w: w}
	g := VaultGrant{Request: r, Typed: r.Fingerprint(), Vault: w.secrets, Name: "broker", Waits: true, Now: w.now}
	for _, call := range []string{"register", "grant", "complete"} {
		desk.fail, desk.calls = call, nil
		if err := s.GrantVault(w.ctx, desk, g); err == nil || err.Error() != "no "+call || desk.calls[len(desk.calls)-1] != call {
			t.Fatalf("%s: %v %v", call, err, desk.calls)
		}
	}
	desk.fail = ""
	other := g
	other.Request, other.Waits = asking(t, "other"), false
	other.Typed = other.Request.Fingerprint()
	w.tr.fail["PutMachineEnvelope"] = errInjected
	if err := s.GrantVault(w.ctx, desk, other); !errors.Is(err, errInjected) {
		t.Fatalf("no envelope for a machine that does not wait: %v", err)
	}
	clear(w.tr.fail)
	n := 1
	for ; ; n++ {
		calls := 0
		w.tr.hook = func(string) error {
			if calls++; calls == n {
				return errInjected
			}
			return nil
		}
		desk.calls = nil
		err := s.GrantVault(w.ctx, desk, g)
		if err == nil && calls < n {
			break
		}
		if !errors.Is(err, errInjected) || slices.Contains(desk.calls, "complete") {
			t.Fatalf("call %d: %v %v", n, err, desk.calls)
		}
	}
	if envs := w.srv.MachineEnvelopes(w.secrets, r.Machine); n < 4 || len(envs) == 0 || !reads(w.eng.VaultLog(w.secrets), r.Machine) {
		t.Fatalf("%d calls, %d envelopes", n, len(envs))
	}
}

// TestRemoveMachine (05 MA-5): the server stops the machine once, and only the vaults that it reads get a new key.
func TestRemoveMachine(t *testing.T) {
	w := newWorld(t)
	s, r := w.session(), asking(t, "broker")
	desk := &serverDesk{w: w}
	second, err := w.eng.CreateVault(w.ctx, w.d, logs.VaultSecrets, nil)
	must(t, err)
	for _, v := range []logs.ID{w.secrets, second} {
		must(t, s.GrantVault(w.ctx, desk, VaultGrant{Request: r, Typed: r.Fingerprint(), Vault: v, Name: "broker", Waits: v == w.secrets, Now: w.now}))
	}
	log := w.eng.VaultLog(w.secrets)
	epoch, personal := log.Epoch(), w.eng.VaultLog(w.personal()).Epoch()
	vaults := []logs.ID{w.personal(), w.secrets, second}
	desk.listErr = errors.New("no list")
	if s.RemoveMachine(w.ctx, desk, r.Machine, vaults) == nil {
		t.Fatal("without the list")
	}
	desk.listErr = nil
	desk.list = []client.RegisteredMachine{{Machine: r.Machine, Bundle: r.Bundle}}
	desk.revokeErr = errors.New("no revoke")
	if s.RemoveMachine(w.ctx, desk, r.Machine, vaults) == nil || !reads(w.eng.VaultLog(w.secrets), r.Machine) {
		t.Fatal("the server still accepts it")
	}
	desk.revokeErr = nil
	w.tr.fail["GetLog:"+string(logs.KindVault)] = errors.New("no log")
	if s.RemoveMachine(w.ctx, desk, r.Machine, vaults) == nil {
		t.Fatal("the vault was not changed")
	}
	clear(w.tr.fail)
	desk.revoked, desk.list[0].Revoked = nil, true
	must(t, s.RemoveMachine(w.ctx, desk, r.Machine, vaults))
	if len(desk.revoked) != 0 {
		t.Fatal("revoked twice at the server")
	}
	if reads(w.eng.VaultLog(w.secrets), r.Machine) || reads(w.eng.VaultLog(second), r.Machine) || w.eng.VaultLog(w.secrets).Epoch() != epoch+1 ||
		w.eng.VaultLog(w.personal()).Epoch() != personal {
		t.Fatal("the vaults after the removal")
	}
}

// TestMachineMirror (09 RV-9): another device of the account changes the server's list of roles at the same time. The entries
// are in the log then, so the removal and the new grant go on.
func TestMachineMirror(t *testing.T) {
	w := newWorld(t)
	s, r := w.session(), asking(t, "broker")
	desk := &serverDesk{w: w}
	g := VaultGrant{Request: r, Typed: r.Fingerprint(), Vault: w.secrets, Name: "broker", Waits: true, Now: w.now}
	must(t, s.GrantVault(w.ctx, desk, g))
	conflicts := 0
	w.tr.hook = func(m string) error {
		if m == "SetVaultMember" && conflicts == 0 {
			conflicts++
			return sync.ErrConflict
		}
		return nil
	}
	desk.calls = nil
	must(t, s.GrantVault(w.ctx, desk, g))
	if conflicts != 1 || !slices.Equal(desk.calls, []string{"register", "grant", "complete"}) || !reads(w.eng.VaultLog(w.secrets), r.Machine) {
		t.Fatalf("%d conflicts, %v", conflicts, desk.calls)
	}
	conflicts = 0
	must(t, s.RemoveMachine(w.ctx, desk, r.Machine, []logs.ID{w.secrets}))
	if conflicts != 1 || reads(w.eng.VaultLog(w.secrets), r.Machine) {
		t.Fatalf("%d conflicts at the removal", conflicts)
	}
}
