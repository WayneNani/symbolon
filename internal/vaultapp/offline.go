package vaultapp

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Local sessions (07 CS-18, OI-74; 03 FR-4 with CS-13): when the server cannot be reached at unlock, or the account
// log it serves forks from this device's branch, the app opens read-only on what this device already validated: the
// account from the copy of its own branch in the client state (CS-13), the vaults from the offline copy beside it
// (devicelayer.OfflineCopy), re-validated by an engine over the persisted state. Nothing is written, neither to the
// server (the replay refuses every write) nor locally (the state, the device record and the copy stay as they are).
// Every sync tries the server again; the switch back runs the unlock's checks (FR-2 against the persisted mark) and a
// full sync before it replaces the local session, so a server that comes back with an older or forked state is
// detected exactly as at an online unlock and the validated local view stays.

// unreachable reports whether an unlock failed because the server could not be reached; only then, or on a fork,
// or if the served log misses what this device knows, does the app open locally. A refused sign-in (a removed device,
// client.ErrUnauthenticated) is neither.
func unreachable(err error) bool { return errors.Is(err, client.ErrUnavailable) }

// misses reports whether the server does not hold what this device validated there (03 FR-2): it shows another version, or an
// older one (a backup, or a server that withholds). The log of another account is that contact's matter.
func misses(err error) bool {
	if sync.PeerStopped(err) {
		return false
	}
	return slices.ContainsFunc([]error{sync.ErrFork, sync.ErrRollback, sync.ErrMissing}, func(e error) bool { return errors.Is(err, e) })
}

// personalFault is why the sync of the personal vault failed, as opposed to that of the account log.
type personalFault struct{ error }

func (f personalFault) Unwrap() error { return f.error }

// state opens the state key and the persisted client state; a missing one is lost (07 CS-23, sync.ErrStateMissing), and
// the key is returned with it.
func (a *App) state(k crypto.Secret, rec *record) (crypto.Secret, *sync.ClientState, error) {
	sk, err := sync.OpenStateKey(k, rec.Authority, rec.StateKey)
	if err != nil {
		return nil, nil, errors.Join(account.ErrSaved, err)
	}
	raw, err := a.syncStore().Load(sync.StateFile)
	if errors.Is(err, sync.ErrNotFound) {
		return sk, nil, sync.ErrStateMissing
	}
	if err != nil {
		return nil, nil, err
	}
	st, err := sync.OpenState(sk, rec.Authority, raw)
	if err != nil {
		return nil, nil, err
	}
	a.newState = false // it is there: nothing to replace (stored.go)
	return sk, st, nil
}

// openLocal opens the device of rec on its own validated copies (no sync yet). Without the copy of the own branch or
// without an offline copy (both are bounded) it fails with cause.
func (a *App) openLocal(rec *record, ps, k crypto.Secret, saved *account.Saved, cause error) (*session, error) {
	sk, st, err := a.state(k, rec)
	if a.newState && errors.Is(err, sync.ErrStateMissing) {
		return nil, cause // the new state comes from the server: the choice stands until it answers
	}
	if err != nil {
		return nil, err
	}
	l, err := st.AccountCopy()
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, cause
	}
	r, err := devicelayer.LoadOffline(a.syncStore(), sk, rec.Authority)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, cause
	}
	// A journalled rotation on the copy restores with the journal's state (the new AK); it is settled online.
	j, err := devicelayer.LoadJournal(a.files())
	if err != nil {
		return nil, err
	}
	d, _, err := devicelayer.RestoreWithJournal(l, saved, j, a.restoreOptions(ps, rec, l),
		func(sealed []byte) (*account.Saved, error) { return devicelayer.OpenSaved(k, rec.Authority, sealed) })
	if err != nil {
		return nil, err
	}
	s, err := a.sessionOver(rec, k, sk, d, offlineConn{r}, r, devicelayer.ReadOnly(a.syncStore()), nil, "",
		sync.StoredRequired)
	if err != nil {
		return nil, err
	}
	s.local = cause
	return s, nil
}

// readLocal reads a local session's vaults from the offline copy and records the status; a copy that does not even
// hold the account's keys or the personal vault fails with the cause that made the app open locally.
func (a *App) readLocal(ctx context.Context, s *session) error {
	failed, err := s.refresh(ctx)
	if err != nil {
		s.wipe()
		return s.local
	}
	a.status.failed, a.status.problem = failed, s.local
	return nil
}

// showOwnLocked replaces a session that synced nothing, because the server misses something of the personal vault, by a local
// one with the cause of that; it stays if this device has no copy either. a.mu is held.
func (a *App) showOwnLocked(ctx context.Context) {
	old := a.s
	k, _ := account.DeviceKEK(old.ps, old.rec.Authority) // as at the unlock just before
	s, err := a.openLocal(old.rec, old.ps, k, old.d.Saved(), a.status.problem)
	if err != nil || a.readLocal(ctx, s) != nil {
		return
	}
	s.ps, old.ps = old.ps, nil
	old.wipe()
	a.setSession(s)
}

// reconnectLocked replaces a local session by an online one once the server answers and the account log holds the
// persisted mark again; a.mu is held. The new session syncs before it replaces the local one: while the server stays
// unreachable, keeps the fork, or serves anything the sync rejects (a rollback), the local session and its view stay
// and the status names the problem.
func (a *App) reconnectLocked(ctx context.Context) {
	err := a.renewLocked(ctx)
	if err != nil {
		if unreachable(err) && misses(a.s.local) {
			err = a.s.local // what the server showed still counts: the SSH agent stays locked (17 SA-19)
		}
		a.s.local, a.status.problem = err, err
	}
	a.agentSyncedLocked(err)
}

// renewLocked opens the device again on the served account log and puts it in the place of the open session, which stays
// if that fails; a.mu is held.
func (a *App) renewLocked(ctx context.Context) error {
	s, err := a.open(ctx, a.s.rec, a.s.ps, false)
	if err != nil {
		return err
	}
	if s.local != nil {
		s.wipe()
		return s.local
	}
	s.reanchor = s.reanchor || a.s.reanchor
	return a.replaceLocked(ctx, s)
}

// flush writes the offline copy of an online session (devicelayer.OfflineCopy.Flush); a local session has none.
func (s *session) flush() {
	if s.offline != nil {
		s.offline.Flush()
	}
}

// offlineConn is the connection of a local session: the replay of the offline copy, and ErrOffline for everything
// beyond the engine's transport.
type offlineConn struct{ *devicelayer.Replay }

func (offlineConn) PutChunk(context.Context, logs.ID, logs.ID, logs.ID, uint64, []byte) error {
	return devicelayer.ErrOffline
}

func (offlineConn) CommitAttachment(context.Context, logs.ID, logs.ID, uint64) error {
	return devicelayer.ErrOffline
}

func (offlineConn) GetChunk(context.Context, logs.ID, logs.ID, uint64) ([]byte, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) PurgeItem(context.Context, logs.ID, logs.ID, uint64) error {
	return devicelayer.ErrOffline
}

func (offlineConn) PushConfig(context.Context) (sync.PushConfig, error) {
	return sync.PushConfig{}, devicelayer.ErrOffline
}

func (offlineConn) RegisterPush(context.Context, sync.PushSubscription) error {
	return devicelayer.ErrOffline
}

func (offlineConn) UnregisterPush(context.Context) error { return devicelayer.ErrOffline }

func (offlineConn) CreateShareLink(context.Context, logs.ID, []byte, []byte, []byte, []byte) error {
	return devicelayer.ErrOffline
}

func (offlineConn) ListShareLinks(context.Context) ([]client.ShareLinkInfo, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) RevokeShareLink(context.Context, logs.ID) error { return devicelayer.ErrOffline }

func (offlineConn) CreateRequestLink(context.Context, logs.ID, []byte, []byte, []byte, []byte, []byte) error {
	return devicelayer.ErrOffline
}

func (offlineConn) ListRequestLinks(context.Context) ([]client.RequestLinkInfo, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) RequestInbox(context.Context, logs.ID) ([]byte, []client.RequestSubmission, error) {
	return nil, nil, devicelayer.ErrOffline
}

func (offlineConn) DeleteRequestSubmission(context.Context, logs.ID, uint32) error {
	return devicelayer.ErrOffline
}

func (offlineConn) RevokeRequestLink(context.Context, logs.ID) error { return devicelayer.ErrOffline }

func (offlineConn) ListAgentRequests(context.Context) ([]sync.AgentListing, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) ListMachines(context.Context) ([]client.RegisteredMachine, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) OpenMachineWindow(context.Context) error { return devicelayer.ErrOffline }

func (offlineConn) ListMachineRequests(context.Context) ([]client.MachineRequest, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) RegisterMachine(context.Context, logs.ID, *crypto.Bundle) error {
	return devicelayer.ErrOffline
}

func (offlineConn) GrantMachine(context.Context, logs.ID, logs.ID) error {
	return devicelayer.ErrOffline
}

func (offlineConn) CompleteMachineRequest(context.Context, logs.ID, []byte) error {
	return devicelayer.ErrOffline
}

func (offlineConn) RevokeMachine(context.Context, logs.ID) error { return devicelayer.ErrOffline }

func (offlineConn) ExportServerData(context.Context) ([]byte, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) VaultAudit(context.Context, logs.ID, int) ([]client.AuditRecord, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) PutAgentDecision(context.Context, logs.ID, []byte) error {
	return devicelayer.ErrOffline
}

func (offlineConn) AgentBundle(context.Context, logs.ID) (*crypto.Bundle, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) PutAccessRequest(context.Context, logs.ID, logs.ID, []byte, uint64) error {
	return devicelayer.ErrOffline
}

func (offlineConn) ListAccessRequests(context.Context, logs.ID) ([]sync.AccessRecord, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) ListOwnAccessRequests(context.Context) ([]sync.AccessRecord, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) DeleteAccessRequest(context.Context, logs.ID, logs.ID) error {
	return devicelayer.ErrOffline
}

func (offlineConn) GetTreeHead(context.Context, string) (tlog.Served, error) {
	return tlog.Served{}, devicelayer.ErrOffline
}

func (offlineConn) GetTreeLeaves(context.Context, uint64, uint64) ([][]byte, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) GetConsistencyProof(context.Context, uint64, uint64) ([]tlog.Hash, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) DeleteAccount(context.Context, string) ([]client.DeletionBlocker, error) {
	return nil, devicelayer.ErrOffline
}

func (offlineConn) RevokeCredential(context.Context, []byte) error { return devicelayer.ErrOffline }

func (offlineConn) ListAuthorities(context.Context) (sync.Registrations, error) {
	return sync.Registrations{}, devicelayer.ErrOffline
}

func (offlineConn) CreateEmergencySetup(context.Context, sync.EmergencySetup) error {
	return devicelayer.ErrOffline
}

func (offlineConn) DeleteEmergencySetup(context.Context, logs.ID) error {
	return devicelayer.ErrOffline
}

func (offlineConn) ListEmergencyShares(context.Context, logs.ID) (sync.EmergencyShareList, error) {
	return sync.EmergencyShareList{}, devicelayer.ErrOffline
}

func (offlineConn) CreateEmergencyRequest(context.Context, logs.ID, logs.ID, logs.ID, []byte) (uint64, error) {
	return 0, devicelayer.ErrOffline
}

func (offlineConn) ListEmergencyRequests(context.Context) (sync.EmergencyRequestList, error) {
	return sync.EmergencyRequestList{}, devicelayer.ErrOffline
}

func (offlineConn) VetoEmergencyRequest(context.Context, logs.ID) error {
	return devicelayer.ErrOffline
}

func (offlineConn) PutEmergencyRelease(context.Context, logs.ID, []byte) error {
	return devicelayer.ErrOffline
}

func (offlineConn) ListEmergencyReleases(context.Context, logs.ID) ([]sync.EmergencyRelease, error) {
	return nil, devicelayer.ErrOffline
}
