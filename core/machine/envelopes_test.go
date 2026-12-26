package machine_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// rotated is a machine that accepted the vault with the item OLD before it was rotated; NEW was written afterwards.
type rotated struct {
	*world
	st    *store
	m     *machine.Machine
	file  string // the machine's file of received envelopes
	calls int    // GetVaultEnvelopes so far
}

func newRotated(t *testing.T, rotate func(w *world, m *machine.Machine)) *rotated {
	t.Helper()
	w := newWorld(t)
	r := &rotated{world: w, st: newStore(), file: "envelopes-" + hex.EncodeToString(w.vault[:])}
	w.write(logs.ID{1}, apiKey("OLD", "old"))
	r.m = w.initMachine(r.st)
	w.approve(r.m, "prod")
	r.reads(r.m, "old", "")
	if r.calls != 0 {
		t.Fatal("envelopes fetched without a rotation")
	}
	rotate(w, r.m)
	w.write(logs.ID{2}, apiKey("NEW", "new"))
	return r
}

func rotateVault(w *world, _ *machine.Machine) { ok(w.t, w.e.RotateVault(w.ctx, w.admin, w.vault)) }

// serve is the machine's transport, whose envelopes are what change returns for the real ones (nil: unchanged).
func (r *rotated) serve(change func([]sync.Envelope) ([]sync.Envelope, error)) sync.Transport {
	tr := r.session(r.m)
	return hook{Transport: tr, getEnvs: func() ([]sync.Envelope, error) {
		r.calls++
		envs, err := tr.GetVaultEnvelopes(r.ctx, r.vault, 0)
		if change == nil || err != nil {
			return envs, err
		}
		return change(envs)
	}}
}

// reads checks the values of OLD and NEW in a live fetch of m ("" for an absent item).
func (r *rotated) reads(m *machine.Machine, old, fresh string) {
	r.t.Helper()
	res, err := m.Secrets(r.ctx, r.serve(nil), "prod")
	ok(r.t, err)
	if res.Offline {
		r.t.Fatal("not live")
	}
	for name, want := range map[string]string{"OLD": old, "NEW": fresh} {
		s, _ := res.Entry.Lookup(name)
		if v, _ := s.Value(); v != want {
			r.t.Fatalf("%s: %q, want %q", name, v, want)
		}
	}
}

// TestRotatedVault (07 MS-7): after every kind of rotation a machine reads the entries of the old and of the new epoch.
// It asks for its envelopes once and keeps them: a later start reads without asking again.
func TestRotatedVault(t *testing.T) {
	for name, rotate := range map[string]func(w *world, m *machine.Machine){
		"rotation": rotateVault,
		"two rotations": func(w *world, m *machine.Machine) {
			rotateVault(w, m)
			w.write(logs.ID{3}, apiKey("BETWEEN", "x"))
			rotateVault(w, m)
		},
		"another machine revoked": func(w *world, _ *machine.Machine) {
			other := w.initMachine(newStore())
			w.approve(other, "prod")
			_, err := w.e.Revoke(w.ctx, w.admin, w.vault, []logs.ID{other.Identity().ID()})
			ok(w.t, err)
			_, err = other.Secrets(w.ctx, w.session(other), "prod")
			want(w.t, err, machine.ErrRevoked)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRotated(t, rotate)
			r.reads(r.m, "old", "new")
			again, err := machine.Open(r.st, platform, r.now)
			ok(t, err)
			r.reads(again, "old", "new")
			if r.calls != 1 {
				t.Fatalf("%d requests for envelopes", r.calls)
			}
			rotateVault(r.world, nil)
			r.write(logs.ID{2}, apiKey("NEW", "newer"))
			r.reads(again, "old", "newer")
			r.reads(again, "old", "newer")
			if r.calls != 2 {
				t.Fatalf("%d requests for envelopes", r.calls)
			}
			// The file is only a copy: lost, damaged or of another vault, it is fetched again.
			raw, err := r.st.Load(r.file)
			ok(t, err)
			for i, b := range [][]byte{nil, raw[:10], append([]byte{raw[0] ^ 1}, raw[1:]...)} {
				ok(t, r.st.Save(r.file, b))
				r.reads(again, "old", "newer")
				if r.calls != 3+i {
					t.Fatalf("%d requests for envelopes", r.calls)
				}
			}
			r.st.forgot[r.file] = true
			r.reads(again, "old", "newer")
		})
	}
}

// TestRotatedWithoutEnvelope (07 MS-7): the server withholds the envelope of the new epoch or serves other ones. The
// machine asks once per read, reports it, keeps nothing and does not use its cache; it reads again once the envelope
// is there.
func TestRotatedWithoutEnvelope(t *testing.T) {
	r := newRotated(t, rotateVault)
	other := r.initMachine(newStore())
	r.approve(other, "prod")
	rotateVault(r.world, nil)
	foreign := r.srv.MachineEnvelopes(r.vault, other.Identity().ID())
	cases := map[string]func([]sync.Envelope) ([]sync.Envelope, error){
		"withheld":        func([]sync.Envelope) ([]sync.Envelope, error) { return nil, nil },
		"another machine": func([]sync.Envelope) ([]sync.Envelope, error) { return foreign, nil },
		"damaged": func(envs []sync.Envelope) ([]sync.Envelope, error) {
			for i := range envs {
				envs[i].Payload = bytes.Clone(envs[i].Payload)
				envs[i].Payload[len(envs[i].Payload)/2] ^= 1
			}
			return envs, nil
		},
		"without a position": func(envs []sync.Envelope) ([]sync.Envelope, error) {
			for i := range envs {
				envs[i].LogSeq = nil
			}
			return envs, nil
		},
		"beyond the log": func(envs []sync.Envelope) ([]sync.Envelope, error) {
			for i := range envs {
				envs[i].LogSeq = new(uint64(99))
			}
			return envs, nil
		},
		"at another rotation": func(envs []sync.Envelope) ([]sync.Envelope, error) {
			envs[0].LogSeq, envs[1].LogSeq = envs[1].LogSeq, envs[0].LogSeq
			return envs, nil
		},
		"only the later one": func(envs []sync.Envelope) ([]sync.Envelope, error) { return envs[1:], nil },
	}
	for name, change := range cases {
		calls := r.calls
		res, err := r.m.Secrets(r.ctx, r.serve(change), "prod")
		if !errors.Is(err, machine.ErrNoEnvelope) || res != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.calls != calls+1 {
			t.Fatalf("%s: %d requests", name, r.calls-calls)
		}
		if _, err := r.st.Load(r.file); !errors.Is(err, sync.ErrNotFound) {
			t.Fatalf("%s: envelopes kept: %v", name, err)
		}
	}
	r.reads(r.m, "old", "new")
	// A part that the server withholds later does not cost the machine what it has.
	rotateVault(r.world, nil)
	r.write(logs.ID{2}, apiKey("NEW", "newer"))
	_, err := r.m.Secrets(r.ctx, r.serve(func(envs []sync.Envelope) ([]sync.Envelope, error) { return envs[2:], nil }), "prod")
	ok(t, err)
	calls := r.calls
	r.reads(r.m, "old", "newer")
	if r.calls != calls {
		t.Fatal("an earlier envelope was lost")
	}
}

// headsUntil is a transport whose heads are errDisk once failed reports true.
type headsUntil struct {
	sync.Transport
	failed func() bool
}

func (h headsUntil) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	if h.failed() {
		return sync.HeadPage{}, errDisk
	}
	return h.Transport.GetHeads(ctx, v, from)
}

// TestRotatedFailures: a server that goes away while the machine asks for its envelopes counts as unreachable (MS-3);
// any other failure, of the server or the disk, is returned.
func TestRotatedFailures(t *testing.T) {
	r := newRotated(t, rotateVault)
	fail := func(err error) sync.Transport {
		return r.serve(func([]sync.Envelope) ([]sync.Envelope, error) { return nil, err })
	}
	res, err := r.m.Secrets(r.ctx, fail(machine.ErrUnreachable), "prod")
	ok(t, err)
	if _, found := res.Entry.Lookup("NEW"); !res.Offline || found {
		t.Fatal("not the cache of the last fetch")
	}
	_, err = r.m.Secrets(r.ctx, fail(sync.ErrForbidden), "prod")
	want(t, err, sync.ErrForbidden)
	r.st.failSave[r.file] = errDisk
	_, err = r.m.Secrets(r.ctx, r.serve(nil), "prod")
	want(t, err, errDisk)
	delete(r.st.failSave, r.file)
	// Once the envelopes are there, another failure of the vault stays what it is, and nothing is kept.
	calls := r.calls
	_, err = r.m.Secrets(r.ctx, headsUntil{Transport: r.serve(nil), failed: func() bool { return r.calls > calls }}, "prod")
	want(t, err, errDisk)
	if _, err := r.st.Load(r.file); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("envelopes kept: %v", err)
	}
	r.reads(r.m, "old", "new")
}

// TestInterruptedRotation: the admin's device breaks off after the rotation and before it delivers the envelope of the
// machine. What needs no new key stays readable, the rest is ErrNoEnvelope until the device completes its outbox.
func TestInterruptedRotation(t *testing.T) {
	r := newRotated(t, func(*world, *machine.Machine) {})
	r.reads(r.m, "old", "new")
	r.undelivered = errDisk
	want(t, r.e.RotateVault(r.ctx, r.admin, r.vault), errDisk)
	r.reads(r.m, "old", "new")
	if r.calls != 0 {
		t.Fatal("asked for envelopes that no item needs")
	}
	_, err := r.e.LoadVaultKeys(r.ctx, r.admin, r.vault)
	ok(t, err)
	r.write(logs.ID{2}, apiKey("NEW", "newer"))
	_, err = r.m.Secrets(r.ctx, r.serve(nil), "prod")
	want(t, err, machine.ErrNoEnvelope)
	r.undelivered = nil
	n, err := r.e.Resume(r.ctx)
	ok(t, err)
	if n != 2 { // the envelope and the mirror (05 RV-9)
		t.Fatalf("%d follow-ups", n)
	}
	r.reads(r.m, "old", "newer")
}

// TestRevokedMachine (05 §10): a machine that the vault log no longer names gets ErrRevoked, not the cache, also from a
// server that still serves it everything. Granted again, it reads on.
func TestRevokedMachine(t *testing.T) {
	r := newRotated(t, rotateVault)
	r.reads(r.m, "old", "new")
	id := r.m.Identity().ID()
	_, err := r.e.Revoke(r.ctx, r.admin, r.vault, []logs.ID{id})
	ok(t, err)
	calls := r.calls
	res, err := r.m.Secrets(r.ctx, r.serve(nil), "prod")
	if !errors.Is(err, machine.ErrRevoked) || res != nil || r.calls != calls {
		t.Fatalf("revoked: %v", err)
	}
	g := r.grant(r.m, "prod", r.admin, r.e, r.vault)
	seq, _ := r.e.VaultLog(r.vault).Find(g.Entry)
	_, err = r.srv.Session(r.admin.Log().Account()).PutMachineEnvelope(r.ctx, r.vault, id, seq, g.Envelope)
	ok(t, err)
	r.write(logs.ID{2}, apiKey("NEW", "newer"))
	r.reads(r.m, "old", "newer")
}
