package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Request links (spec/18 §7, migration 00017). The store never sees the link key, the password, the request's keys
// or the target vault; it keeps terms, sealed form, verifier, the requester's wrapped state and the submissions, and
// app.submit_request_link ends a request with its last allowed submission.

// Request-link states as ListRequestLinks reports them.
const (
	RequestActive  = "active"
	RequestUsed    = "used"
	RequestExpired = "expired"
	RequestRevoked = "revoked"
	RequestLocked  = "locked"
)

// NewRequestLink is a request the caller stores. Expires and MaxSubmissions come from the parsed terms.
type NewRequestLink struct {
	ID             ID
	Terms          []byte
	Blob           []byte
	Verifier       []byte
	State          []byte
	Expires        time.Time
	MaxSubmissions int
	// Mail is the sealed address of a request with email (spec/18 MC-4), nil otherwise.
	Mail []byte
}

// RequestLinkInfo is what the owner's list shows of a request: never terms, form, verifier or state.
type RequestLinkInfo struct {
	ID             ID
	Created        time.Time
	Expires        time.Time
	MaxSubmissions int
	Submissions    int
	Pending        int
	Failed         int
	State          string
	// Email confirmation (spec/18 MC-9): whether the request has it, codes sent, wrong codes tried.
	Email        bool
	CodesSent    int
	CodeFailures int
}

// RequestSubmission is one stored submission.
type RequestSubmission struct {
	Seq      int
	Received time.Time
	Enc      []byte
	Ct       []byte
}

// CreateRequestLink stores a request of the caller (RL-10). An expiry outside (now, now + 30 days + 1 h] is
// ErrInvalid, an id that exists ErrConflict, more than 32 open or 128 stored requests ErrRateLimited.
func (s *Store) CreateRequestLink(ctx context.Context, id Identity, l NewRequestLink) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.create_request_link($1, $2, $3, $4, $5, $6, $7, $8)",
			uid(l.ID), l.Terms, l.Blob, l.Verifier, l.State, l.Expires, l.MaxSubmissions, l.Mail)
		return err
	})
}

// ListRequestLinks returns at most limit requests of the caller after the given id (zero for the first page),
// ordered by id, and whether more follow.
func (s *Store) ListRequestLinks(ctx context.Context, id Identity, after ID, limit int) ([]RequestLinkInfo, bool, error) {
	var out []RequestLinkInfo
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "select app.purge_request_links()"); err != nil {
			return err
		}
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `
			select l.id, l.created_at, l.expires_at, l.max_submissions, l.submissions,
			       (select count(*) from app.request_submissions s where s.request_id = l.id), l.failed_attempts,
			       l.email, l.codes_sent, l.code_failures,
			       case when l.revoked_at is not null then 'revoked'
			            when l.failed_attempts >= 10 or l.code_failures >= 5 then 'locked'
			            when l.submissions >= l.max_submissions then 'used'
			            when l.expires_at <= now() then 'expired'
			            else 'active' end
			  from app.request_links l
			 where l.owner_account = app.current_account_id() and ($1::uuid is null or l.id > $1)
			 order by l.id limit $2`, optUID(after), limit+1)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (RequestLinkInfo, error) {
			var l RequestLinkInfo
			var u pgtype.UUID
			err := r.Scan(&u, &l.Created, &l.Expires, &l.MaxSubmissions, &l.Submissions, &l.Pending, &l.Failed,
				&l.Email, &l.CodesSent, &l.CodeFailures, &l.State)
			l.ID = u.Bytes
			return l, err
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

// RequestInbox returns the stored state of a request of the caller and its pending submissions ordered by seq; a
// request of someone else or none at all is ErrNotFound.
func (s *Store) RequestInbox(ctx context.Context, id Identity, link ID) (state []byte, subs []RequestSubmission, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select * from app.request_inbox($1)`, uid(link))
		all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (inboxRow, error) {
			var x inboxRow
			err := r.Scan(&x.state, &x.seq, &x.received, &x.enc, &x.ct)
			return x, err
		})
		if err != nil {
			return err
		}
		state = all[0].state // the function returns at least one row (seq null without submissions)
		for _, x := range all {
			if x.seq != nil {
				subs = append(subs, RequestSubmission{Seq: int(*x.seq), Received: *x.received, Enc: x.enc, Ct: x.ct})
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return state, subs, nil
}

// inboxRow is one row of app.request_inbox: the state and a submission, or no submission (seq nil).
type inboxRow struct {
	state    []byte
	seq      *int64
	received *time.Time
	enc, ct  []byte
}

// DeleteRequestSubmission removes one pending submission of a request of the caller; anything else is ErrNotFound.
func (s *Store) DeleteRequestSubmission(ctx context.Context, id Identity, link ID, seq int) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.delete_request_submission($1, $2)", uid(link), seq)
		return err
	})
}

// RevokeRequestLink ends a request of the caller now (RL-14); a request of someone else or none at all is
// ErrNotFound.
func (s *Store) RevokeRequestLink(ctx context.Context, id Identity, link ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.revoke_request_link($1)", uid(link))
		return err
	})
}

// OpenRequestLink is the submitter page's anonymous fetch (RL-12, spec/18 MC-6, MC-7). accessHash is
// H(LABEL("request-access") ‖ A), codeHash H(LABEL("mail-code") ‖ id ‖ code) or nil. Errors as OpenShareLink.
func (s *Store) OpenRequestLink(ctx context.Context, link ID, accessHash, codeHash []byte) (terms, blob []byte, err error) {
	var result string
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select * from app.open_request_link($1, $2, $3)", uid(link), accessHash, codeHash).
			Scan(&result, &terms, &blob)
	})
	if err != nil {
		return nil, nil, err
	}
	if err := linkResult(result); err != nil {
		return nil, nil, err
	}
	return terms, blob, nil
}

// SubmitRequestLink stores an anonymous submission (RL-12); a request with email needs the current code (MC-7).
func (s *Store) SubmitRequestLink(ctx context.Context, link ID, accessHash, codeHash, enc, ct []byte) error {
	var result string
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.submit_request_link($1, $2, $3, $4, $5)", uid(link), accessHash, codeHash,
			enc, ct).Scan(&result)
	})
	if err != nil {
		return err
	}
	return linkResult(result)
}

// SendRequestLinkCode is SendShareLinkCode for a request with email (spec/18 MC-5).
func (s *Store) SendRequestLinkCode(ctx context.Context, link ID, accessHash, mailKey []byte, code string, codeHash []byte) error {
	var result string
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.send_request_link_code($1, $2, $3, $4, $5)", uid(link), accessHash, mailKey,
			code, codeHash).Scan(&result)
	})
	if err != nil {
		return err
	}
	return linkResult(result)
}

// PurgeRequestLinks runs one bounded purge (RL-13) and returns the number of rows changed.
func (s *Store) PurgeRequestLinks(ctx context.Context) (n int, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.purge_request_links()").Scan(&n)
	})
	return n, err
}
