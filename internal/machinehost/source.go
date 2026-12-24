// Package machinehost is what the machine services share (internal/eso, internal/broker, internal/agentproxy): the
// serialised source of a machine's vaults with its reuse window, the bounded files of the operator, the machine of a
// CLI data directory, and the pair of listeners (API over TLS 1.3, health probes on loopback) with its shutdown. The
// configuration, the handlers and the readiness stay with each service.
package machinehost

import (
	"context"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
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

// Source yields the secrets of a vault by its local name.
type Source interface {
	Vault(ctx context.Context, name string) (Vault, error)
}

// Dialer returns a machine session. A failure to reach the server must match machine.ErrUnreachable (MS-3).
type Dialer func(ctx context.Context) (sync.Transport, error)

// fetchTimeout bounds one fetch; MaxFresh bounds the reuse window of a live fetch (21 KE-10, 22 BR-3).
const (
	fetchTimeout = 30 * time.Second
	MaxFresh     = 300 * time.Second
)

// MachineSource is the Source of a machine (21 KE-10, 22 BR-3): fetches are serialised, live first through the machine
// (which validates everything and falls back to its encrypted cache only when the server is unreachable); a live
// result is reused for the window fresh, a cache hit never. It is safe for concurrent use.
type MachineSource struct {
	m      *machine.Machine
	dial   Dialer
	fresh  time.Duration
	now    func() time.Time
	lock   chan struct{} // serialises the use of the machine and guards recent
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

// acquire waits for the machine; a caller whose context ends first gives up.
func (s *MachineSource) acquire(ctx context.Context) error {
	select {
	case s.lock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Vault implements Source.
func (s *MachineSource) Vault(ctx context.Context, name string) (Vault, error) {
	if err := s.acquire(ctx); err != nil {
		return Vault{}, err
	}
	defer func() { <-s.lock }()
	r := s.recent[name] // absent: the zero time, which has passed
	if s.now().Before(r.until) {
		return Vault{Secrets: r.secrets}, nil
	}
	delete(s.recent, name)
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	t, err := machine.Dialed(s.dial(ctx))
	if err != nil {
		return Vault{}, err
	}
	res, err := s.m.Secrets(ctx, t, name)
	if err != nil {
		return Vault{}, err
	}
	if !res.Offline {
		s.recent[name] = recent{secrets: res.Entry.Secrets, until: s.now().Add(s.fresh)}
	}
	return Vault{Secrets: res.Entry.Secrets, Offline: res.Offline}, nil
}

// Keys returns the machine's keys and its machine id.
func (s *MachineSource) Keys() (*crypto.AuthorityKeys, logs.ID) {
	id := s.m.Identity()
	return id.Keys(), id.ID()
}

// Owner syncs the owner's account log live, serialised with the fetches (the machine's store is shared). There is no
// cache fallback: an unreachable server is an error.
func (s *MachineSource) Owner(ctx context.Context) (*logs.AccountLog, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { <-s.lock }()
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	t, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	return s.m.Owner(ctx, t)
}
