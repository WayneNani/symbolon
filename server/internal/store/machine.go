package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Machines (spec/05 §10 MA-1…MA-6). Machine requests live in the rendezvous table (kind "machine").

// MachineRequestKind is the rendezvous kind of machine requests.
const MachineRequestKind = "machine"

// OpenMachineWindow opens or renews the machine window of the caller's account for 10 minutes (spec/05 MA-7) and
// returns its expiry.
func (s *Store) OpenMachineWindow(ctx context.Context, id Identity) (expires time.Time, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.open_machine_window()").Scan(&expires)
	})
	return expires, err
}

// CreateMachineRequest stores the request of a machine without a session (definer function): only while the
// account's machine window is open (ErrForbidden otherwise) and at most 8 per window (MA-7). pollHash is the hash of
// the poll token the machine gets.
func (s *Store) CreateMachineRequest(ctx context.Context, machine, account ID, request, pollHash []byte) (expires time.Time, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.create_machine_request($1, $2, $3, $4)", uid(machine), uid(account), request,
			pollHash).Scan(&expires)
	})
	return expires, err
}

// Rendezvous is an open rendezvous request.
type Rendezvous struct {
	ID      ID
	Request []byte
}

// ListMachineRequests returns the newest 8 open machine requests of the caller's account, newest first: a window
// takes at most 8 (MA-7), so the requests of the current window are always among them, even when bots filled an
// earlier one.
func (s *Store) ListMachineRequests(ctx context.Context, id Identity) ([]Rendezvous, error) {
	var out []Rendezvous
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select id, request from app.pairing_sessions
		                             where kind = 'machine' and completed_at is null and expires_at > now()
		                             order by created_at desc, id limit 8`)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Rendezvous, error) {
			var v Rendezvous
			var rid pgtype.UUID
			err := r.Scan(&rid, &v.Request)
			v.ID = rid.Bytes
			return v, err
		})
		return err
	})
	return out, err
}

// RegisterMachine records a machine bundle for the caller's account. Registering the same machine with the same
// kid again succeeds; another account's machine id or another bundle is ErrConflict.
func (s *Store) RegisterMachine(ctx context.Context, id Identity, machine ID, kid, bundle []byte) error {
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into app.machines (id, account_id, kid, bundle) values ($1, $2, $3, $4)`,
			uid(machine), uid(id.Account), kid, bundle)
		return err
	})
	if !errors.Is(err, ErrConflict) {
		return err
	}
	var same bool
	if err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select exists (select 1 from app.machines where id = $1 and kid = $2 and revoked_at is null)`,
			uid(machine), kid).Scan(&same)
	}); err != nil {
		return err
	}
	if !same {
		return ErrConflict
	}
	return nil
}

// Machine is a registered machine.
type Machine struct {
	ID      ID
	Bundle  []byte
	Revoked bool
}

// ListMachines returns at most limit machines of the caller's account after the given id, ordered by id, and
// whether more follow.
func (s *Store) ListMachines(ctx context.Context, id Identity, after ID, limit int) ([]Machine, bool, error) {
	var out []Machine
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select id, bundle, revoked_at is not null from app.machines
		                             where ($1::uuid is null or id > $1) order by id limit $2`, optUID(after), limit+1)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Machine, error) {
			var m Machine
			var mid pgtype.UUID
			err := r.Scan(&mid, &m.Bundle, &m.Revoked)
			m.ID = mid.Bytes
			return m, err
		})
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// RevokeMachine marks a machine of the caller's account revoked; its sessions end (session_by_token).
func (s *Store) RevokeMachine(ctx context.Context, id Identity, machine ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		return affected(tx.Exec(ctx, "update app.machines set revoked_at = now() where id = $1 and revoked_at is null", uid(machine)))
	})
}

// GrantMachine gives a machine of the caller's account read access to a vault the caller administers; granting
// again succeeds.
func (s *Store) GrantMachine(ctx context.Context, id Identity, vault, machine ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into app.machine_grants (vault_id, machine_id) values ($1, $2)
		                        on conflict (vault_id, machine_id) do nothing`, uid(vault), uid(machine))
		return err
	})
}

// MachineEnvelope is a TK envelope of a machine.
type MachineEnvelope struct {
	ID      ID
	LogSeq  int64
	Payload []byte
	Cursor  int64
}

// PutMachineEnvelope stores a TK envelope for a machine granted the vault (vault admins) and returns its cursor.
func (s *Store) PutMachineEnvelope(ctx context.Context, id Identity, vault, machine ID, e MachineEnvelope) (cursor int64, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `insert into app.machine_envelopes (vault_id, machine_id, id, log_seq, payload)
		                         values ($1, $2, $3, $4, $5) returning seq`,
			uid(vault), uid(machine), uid(e.ID), e.LogSeq, e.Payload).Scan(&cursor)
	})
	return cursor, err
}

// SigninMachine returns the bundle of a registered, not revoked machine of an active account.
func (s *Store) SigninMachine(ctx context.Context, account, machine ID) (bundle []byte, err error) {
	// An unknown, revoked or foreign machine yields null, filtered to no row: pgx.ErrNoRows, mapped to ErrNotFound.
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select b from app.signin_machine($1, $2) b where b is not null", uid(account), uid(machine)).Scan(&bundle)
	})
	return bundle, err
}

// CreateMachineSession creates a machine session (privilege machine.read only) after a verified machine sign-in.
func (s *Store) CreateMachineSession(ctx context.Context, account, machine ID, tokenHash, sessionKey []byte,
	ttl time.Duration) (expires time.Time, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.create_machine_session($1, $2, $3, $4, $5)", tokenHash, uid(account),
			uid(machine), sessionKey, ttl).Scan(&expires)
	})
	return expires, err
}

// MachineAccess is Access for a machine session: whether the vault is granted to the calling machine and belongs to its
// account. No IdP gate applies (spec/24 IP-14).
func (s *Store) MachineAccess(ctx context.Context, id Identity, _, vault ID) (a Access, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.machine_vault($1)", uid(vault)).Scan(&a.Vault)
	})
	return a, err
}

// ListMachineGrants returns the vaults granted to the calling machine (at most 256), ordered by id.
func (s *Store) ListMachineGrants(ctx context.Context, id Identity) ([]ID, error) {
	var out []ID
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select g.vault_id from app.machine_grants g
		                             where g.machine_id = app.current_machine() and app.machine_vault(g.vault_id)
		                             order by g.vault_id limit 256`)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ID, error) {
			var v pgtype.UUID
			err := r.Scan(&v)
			return v.Bytes, err
		})
		return err
	})
	return out, err
}

// GetMachineEnvelopes returns at most limit TK envelopes of the calling machine for a vault after a cursor,
// through the audited fetch function, and whether more follow.
func (s *Store) GetMachineEnvelopes(ctx context.Context, id Identity, vault ID, after int64, limit int) ([]MachineEnvelope, bool, error) {
	var out []MachineEnvelope
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.fetch_machine_envelopes($1, $2, $3)", uid(vault), after, limit+1)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (MachineEnvelope, error) {
			var e MachineEnvelope
			var eid pgtype.UUID
			err := r.Scan(&e.Cursor, &eid, &e.LogSeq, &e.Payload)
			e.ID = eid.Bytes
			return e, err
		})
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}
