package broker

import (
	"context"
	"errors"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Vault is what a Source returns for one vault name: its decrypted secrets and whether the machine cache served
// them (server unreachable, MS-3).
type Vault struct {
	Secrets []machine.Secret
	Offline bool
}

// Source yields the secrets of a vault by its local name (BR-3).
type Source interface {
	Vault(ctx context.Context, name string) (Vault, error)
}

// Dialer returns a machine session. A failure to reach the server must match machine.ErrUnreachable, the only
// error that lets the machine use its cache (MS-3).
type Dialer func(ctx context.Context) (sync.Transport, error)

// FetchTimeout bounds one fetch of a vault (BR-3); MaxFresh bounds the reuse window of a live fetch.
const (
	FetchTimeout = 30 * time.Second
	MaxFresh     = 300 * time.Second
)

// MachineSource is the Source of the broker's machine (BR-3): fetches are serialised, live first through the
// machine (which validates everything and falls back to its encrypted cache only when the server is unreachable);
// a live result is reused for the window fresh. It is safe for concurrent use.
type MachineSource struct {
	m      *machine.Machine
	dial   Dialer
	fresh  time.Duration
	now    func() time.Time
	lock   chan struct{} // serialises fetches and guards recent
	recent map[string]recent
}

type recent struct {
	secrets []machine.Secret
	until   time.Time
}

// NewMachineSource returns the Source of m. fresh is the reuse window of live fetches (0 disables it, at most
// MaxFresh); now is the clock of that window.
func NewMachineSource(m *machine.Machine, dial Dialer, fresh time.Duration, now func() time.Time) *MachineSource {
	return &MachineSource{m: m, dial: dial, fresh: min(max(fresh, 0), MaxFresh), now: now,
		lock: make(chan struct{}, 1), recent: map[string]recent{}}
}

// Vault implements Source.
func (s *MachineSource) Vault(ctx context.Context, name string) (Vault, error) {
	select {
	case s.lock <- struct{}{}:
	case <-ctx.Done():
		return Vault{}, ctx.Err()
	}
	defer func() { <-s.lock }()
	if r, ok := s.recent[name]; ok {
		if s.now().Before(r.until) {
			return Vault{Secrets: r.secrets}, nil
		}
		delete(s.recent, name)
	}
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	t, err := s.dial(ctx)
	if errors.Is(err, machine.ErrUnreachable) {
		t, err = down{err: err}, nil
	}
	if err != nil {
		return Vault{}, err
	}
	r, err := s.m.Secrets(ctx, t, name)
	if err != nil {
		return Vault{}, err
	}
	if !r.Offline {
		s.recent[name] = recent{secrets: r.Entry.Secrets, until: s.now().Add(s.fresh)}
	}
	return Vault{Secrets: r.Entry.Secrets, Offline: r.Offline}, nil
}

// down stands for a server that could not be dialled: the machine's first call (GetLog of the trusted account log)
// fails with the dial error, which matches machine.ErrUnreachable, so the machine falls back to its cache (MS-3).
type down struct {
	sync.Transport
	err error
}

func (d down) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) { return nil, d.err }
