package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// LogAppend is one entry to append to a signed log. PrevHash is nil for seq 0; Bound is the head that a vault-log entry
// names (nil: none; never set on reads).
type LogAppend struct {
	Seq       int64
	PrevHash  []byte
	EntryHash []byte
	Entry     []byte
	Bound     *HeadBound
}

// HeadBound is the head that a vault-log entry names, as the client states it (spec/04 SY-10): seq -1 without a hash is
// the empty chain.
type HeadBound struct {
	Seq  int64
	Hash []byte
}

// LogEntry is a stored entry.
type LogEntry = LogAppend

// pageBytes ends a page of logs or heads early so one response stays far below the send limit.
const pageBytes = 8 << 20

// AppendLog appends to the caller's account log (kind "account", log = own account) or to a vault log (kind
// "vault", caller must be vault admin). An entry that names a head other than the end of the stored chain is ErrConflict
// (spec/04 SY-10). An entry that is stored already is a repeated request and succeeds.
func (s *Store) AppendLog(ctx context.Context, id Identity, kind string, log ID, e LogAppend) error {
	err := s.tx(ctx, &id, func(tx pgx.Tx) error { return appendLog(ctx, tx, kind, log, e) })
	return s.repeated(ctx, id, err, `select 1 from app.log_entries
	                                   where log_kind = $1 and log_id = $2 and seq = $3 and entry_hash = $4 and entry = $5`,
		kind, uid(log), e.Seq, e.EntryHash, e.Entry)
}

// repeated returns nil instead of a conflict if the query finds what the caller wanted to store.
func (s *Store) repeated(ctx context.Context, id Identity, err error, query string, args ...any) error {
	if !errors.Is(err, ErrConflict) {
		return err
	}
	found := s.tx(ctx, &id, func(tx pgx.Tx) error {
		var one int
		return tx.QueryRow(ctx, query, args...).Scan(&one)
	})
	if errors.Is(found, ErrNotFound) {
		return err
	}
	return found
}

func appendLog(ctx context.Context, tx pgx.Tx, kind string, log ID, e LogAppend) error {
	var seq *int64
	var hash []byte
	if e.Bound != nil {
		seq, hash = &e.Bound.Seq, e.Bound.Hash
	}
	_, err := tx.Exec(ctx, `insert into app.log_entries (log_kind, log_id, seq, prev_hash, entry_hash, entry, author_account,
	                                                     bound_seq, bound_hash)
	                        values ($1, $2, $3, $4, $5, $6, app.current_account_id(), $7, $8)`,
		kind, uid(log), e.Seq, e.PrevHash, e.EntryHash, e.Entry, seq, hash)
	return err
}

// GetLog returns at most limit entries of a log from seq on (fewer when they exceed 8 MiB) and whether more follow.
func (s *Store) GetLog(ctx context.Context, id Identity, kind string, log ID, from int64, limit int) ([]LogEntry, bool, error) {
	var out []LogEntry
	var more bool
	err := s.tx(ctx, &id, func(tx pgx.Tx) (err error) {
		out, more, err = getLog(ctx, tx, kind, log, from, limit)
		return err
	})
	return out, more, err
}

func getLog(ctx context.Context, tx pgx.Tx, kind string, log ID, from int64, limit int) ([]LogEntry, bool, error) {
	// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
	rows, _ := tx.Query(ctx, `select seq, prev_hash, entry_hash, entry from app.log_entries
	                             where log_kind = $1 and log_id = $2 and seq >= $3 order by seq limit $4`,
		kind, uid(log), from, limit+1)
	return logPage(rows, limit)
}

// logPage returns a page of the rows, which were fetched with one extra, and whether more follow.
func logPage(rows pgx.Rows, limit int) ([]LogEntry, bool, error) {
	entries, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (LogEntry, error) {
		var e LogEntry
		err := r.Scan(&e.Seq, &e.PrevHash, &e.EntryHash, &e.Entry)
		return e, err
	})
	if err != nil {
		return nil, false, err
	}
	n := page(len(entries), limit, func(i int) int { return len(entries[i].Entry) })
	return entries[:n], n < len(entries), nil
}

// page returns how many of total rows (fetched with one extra) fit into a page of limit rows and pageBytes bytes;
// always at least one row when there is one.
func page(total, limit int, size func(int) int) int {
	n, bytes := 0, 0
	for n < total && n < limit {
		bytes += size(n)
		if n > 0 && bytes > pageBytes {
			break
		}
		n++
	}
	return n
}

// CreateVault registers a vault with the caller as owner and admin.
func (s *Store) CreateVault(ctx context.Context, id Identity, vault ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "insert into app.vaults (id, owner_account) values ($1, app.current_account_id())", uid(vault))
		return err
	})
}

// Head is a stored vault head. PrevHash is nil for seq 0. LogSeq is the position in the vault log that the head names, as
// the client states it (not set on reads).
type Head struct {
	Seq      int64
	PrevHash []byte
	HeadHash []byte
	Head     []byte
	LogSeq   int64
}

// PutHead appends the next head of a vault. A head that contradicts a stored log entry that names a head is
// ErrConflict (spec/04 SY-10).
func (s *Store) PutHead(ctx context.Context, id Identity, vault ID, h Head) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into app.vault_heads (vault_id, seq, prev_hash, head_hash, head, author_account, log_seq)
		                        values ($1, $2, $3, $4, $5, app.current_account_id(), $6)`,
			uid(vault), h.Seq, h.PrevHash, h.HeadHash, h.Head, h.LogSeq)
		return err
	})
}

// GetHeads returns at most limit heads from seq on and whether more follow.
func (s *Store) GetHeads(ctx context.Context, id Identity, vault ID, from int64, limit int) ([]Head, bool, error) {
	var out []Head
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select seq, prev_hash, head_hash, head from app.vault_heads
		                             where vault_id = $1 and seq >= $2 order by seq limit $3`, uid(vault), from, limit+1)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Head, error) {
			var h Head
			err := r.Scan(&h.Seq, &h.PrevHash, &h.HeadHash, &h.Head)
			return h, err
		})
		return err
	})
	if err != nil {
		return nil, false, err
	}
	n := page(len(out), limit, func(i int) int { return len(out[i].Head) })
	return out[:n], n < len(out), nil
}

// ItemRef names one item revision. Hash is the SHA-256 of the blob (spec/04 SY-6); a stored blob is matched by all
// three, so race losers under the same revision number are never returned for another hash.
type ItemRef struct {
	Item ID
	Rev  int64
	Hash []byte
}

// ItemBlob is one stored item revision.
type ItemBlob struct {
	ItemRef
	Blob []byte
}

// PutItemBlobs stores item revisions, all or none, each under its content hash (generated by the database, spec/04
// SY-6). The same bytes again are ErrConflict; other bytes at the same revision are stored next to them; a revision
// without a blob at rev - 1 is ErrSequence. A revision beyond the quota of the vault or of the writing account is
// ErrVaultFull or ErrAccountFull (IQ-1).
func (s *Store) PutItemBlobs(ctx context.Context, id Identity, vault ID, q Quota, blobs ...ItemBlob) error {
	items, revs, bytes := make([]pgtype.UUID, len(blobs)), make([]int64, len(blobs)), make([][]byte, len(blobs))
	for i, b := range blobs {
		items[i], revs[i], bytes[i] = uid(b.Item), b.Rev, b.Blob
	}
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.put_item_blobs($1, $2, $3, $4, $5, $6)", uid(vault), items, revs, bytes, q.Vault,
			q.Account)
		return err
	})
}

// GetItemBlobs returns the requested revisions that exist, matched by item, revision and hash, up to 512 KiB and at least
// one, through the audited fetch function.
func (s *Store) GetItemBlobs(ctx context.Context, id Identity, vault ID, refs []ItemRef) ([]ItemBlob, error) {
	items := make([]pgtype.UUID, len(refs))
	revs := make([]int64, len(refs))
	hashes := make([][]byte, len(refs))
	for i, r := range refs {
		items[i], revs[i], hashes[i] = uid(r.Item), r.Rev, r.Hash
	}
	var out []ItemBlob
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.fetch_item_blobs($1, $2, $3, $4)", uid(vault), items, revs, hashes)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ItemBlob, error) {
			var b ItemBlob
			var item pgtype.UUID
			err := r.Scan(&item, &b.Rev, &b.Blob)
			b.Item = item.Bytes
			return b, err
		})
		return err
	})
	return out, err
}

// Envelope is an SC envelope or wrap of an account.
type Envelope struct {
	ID        ID
	Recipient []byte
	LogSeq    *int64
	Payload   []byte
	Cursor    int64
}

// PutEnvelope stores an envelope of the caller's account and returns its cursor.
func (s *Store) PutEnvelope(ctx context.Context, id Identity, e Envelope) (cursor int64, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `insert into app.envelopes (account_id, id, recipient, log_seq, payload)
		                         values (app.current_account_id(), $1, $2, $3, $4) returning seq`,
			uid(e.ID), e.Recipient, e.LogSeq, e.Payload).Scan(&cursor)
	})
	return cursor, err
}

// GetEnvelopes returns at most limit envelopes of the caller for one recipient after a cursor, through the
// audited fetch function, and whether more follow.
func (s *Store) GetEnvelopes(ctx context.Context, id Identity, recipient []byte, after int64, limit int) ([]Envelope, bool, error) {
	var out []Envelope
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.fetch_envelopes($1, $2, $3)", recipient, after, limit+1)
		var err error
		out, err = pgx.CollectRows(rows, scanEnvelope)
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

func scanEnvelope(r pgx.CollectableRow) (Envelope, error) {
	var e Envelope
	var id pgtype.UUID
	err := r.Scan(&e.Cursor, &id, &e.Recipient, &e.LogSeq, &e.Payload)
	e.ID = id.Bytes
	return e, err
}

// RecoveryMaterial is what an unauthenticated recovery client gets (spec/05 §4 step 2).
type RecoveryMaterial struct {
	Account   ID
	Entries   []LogEntry
	More      bool
	Envelopes []Envelope
}

// Recovery counts one fetch against the per-account limit (10 per hour, enforced in the database) and returns the
// account log page and the newest envelope per active recovery authority. Unknown handles are ErrNotFound.
func (s *Store) Recovery(ctx context.Context, handle string, from int64, limit int) (RecoveryMaterial, error) {
	var m RecoveryMaterial
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		// An unknown handle yields null, filtered to no row: pgx.ErrNoRows, mapped to ErrNotFound.
		var account pgtype.UUID
		if err := tx.QueryRow(ctx, "select a from app.begin_recovery($1) a where a is not null", handle).Scan(&account); err != nil {
			return err
		}
		m.Account = account.Bytes
		var err error
		if m.Entries, m.More, err = getLog(ctx, tx, "account", m.Account, from, limit); err != nil {
			return err
		}
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.fetch_recovery_envelopes()")
		m.Envelopes, err = pgx.CollectRows(rows, scanEnvelope)
		return err
	})
	return m, err
}

// Rendezvous kinds.
const (
	Pairing      = "pairing"
	Confirmation = "confirm"
)

// OpenPairingWindow opens or renews the pairing window of the caller's account for 10 minutes (spec/05 PR-11) and
// returns its expiry.
func (s *Store) OpenPairingWindow(ctx context.Context, id Identity) (expires time.Time, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.open_pairing_window()").Scan(&expires)
	})
	return expires, err
}

// CreatePairing stores a pairing request from a device without a session (definer function): only while the
// account's pairing window is open (ErrForbidden otherwise) and at most 8 per window (PR-11). pollHash is the hash
// of the poll token the creator gets.
func (s *Store) CreatePairing(ctx context.Context, pairing, account ID, request, pollHash []byte) (expires time.Time, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.create_pairing($1, $2, $3, $4)", uid(pairing), uid(account), request, pollHash).Scan(&expires)
	})
	return expires, err
}

// CreateConfirmation stores a head-confirmation request of the caller's account for 10 minutes.
func (s *Store) CreateConfirmation(ctx context.Context, id Identity, confirmation ID, request, pollHash []byte) (expires time.Time, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `insert into app.pairing_sessions (id, kind, account_id, request, poll_token_hash, expires_at)
		                         values ($1, 'confirm', app.current_account_id(), $2, $3, now() + interval '10 minutes')
		                         returning expires_at`, uid(confirmation), request, pollHash).Scan(&expires)
	})
	return expires, err
}

// RendezvousRequest returns the request of an open pairing or confirmation of the caller's account.
func (s *Store) RendezvousRequest(ctx context.Context, id Identity, kind string, rid ID) (request []byte, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select request from app.pairing_sessions where id = $1 and kind = $2 and completed_at is null",
			uid(rid), kind).Scan(&request)
	})
	return request, err
}

// CompleteRendezvous stores the response of an open pairing or confirmation of the caller's account, once.
func (s *Store) CompleteRendezvous(ctx context.Context, id Identity, kind string, rid ID, response []byte) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		return affected(tx.Exec(ctx, `update app.pairing_sessions set response = $3, completed_at = now()
		                               where id = $1 and kind = $2 and completed_at is null`, uid(rid), kind, response))
	})
}

// TakeRendezvousResponse returns the response when it exists and deletes the session; ready is false while there
// is none. id is nil for pairings (the new device has no session).
func (s *Store) TakeRendezvousResponse(ctx context.Context, id *Identity, kind string, rid ID, pollHash []byte) (ready bool, response []byte, err error) {
	err = s.tx(ctx, id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select * from app.take_rendezvous_response($1, $2, $3)", kind, uid(rid), pollHash).Scan(&ready, &response)
	})
	return ready, response, err
}

// Gossip is the newest gossip record of one authority of an account (spec/07 §7).
type Gossip struct {
	Authority ID
	Record    []byte
}

// PutGossip stores the caller's newest gossip record for one of its registered authorities and replaces the
// previous one. An authority that is not registered for the account is ErrInvalid (foreign key).
func (s *Store) PutGossip(ctx context.Context, id Identity, g Gossip) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into app.gossip (account_id, authority_id, record)
		                        values (app.current_account_id(), $1, $2)
		                        on conflict (account_id, authority_id) do update
		                        set record = excluded.record, updated_at = now(), version = app.gossip.version + 1`,
			uid(g.Authority), g.Record)
		return err
	})
}

// GetGossip returns at most limit gossip records of the caller after the given authority id (zero: from the
// start), ordered by authority id, and whether more follow.
func (s *Store) GetGossip(ctx context.Context, id Identity, after ID, limit int) ([]Gossip, bool, error) {
	var out []Gossip
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select authority_id, record from app.gossip
		                             where account_id = app.current_account_id() and ($1::uuid is null or authority_id > $1)
		                             order by authority_id limit $2`, optUID(after), limit+1)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Gossip, error) {
			var g Gossip
			var a pgtype.UUID
			err := r.Scan(&a, &g.Record)
			g.Authority = a.Bytes
			return g, err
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
