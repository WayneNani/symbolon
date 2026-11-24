package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// External share links (spec/08 §5, migration 00007). The store never sees the link key or the password; it keeps
// meta, ciphertext and verifier, and app.open_share_link counts views and deletes the ciphertext with the last one.

// Share-link states as ListShareLinks reports them.
const (
	ShareActive   = "active"
	ShareConsumed = "consumed"
	ShareExpired  = "expired"
	ShareRevoked  = "revoked"
	ShareLocked   = "locked"
)

// NewShareLink is a share the caller stores. Expires and MaxViews come from the parsed meta; Mail is the sealed
// address of a share with email (spec/18 MC-4), nil otherwise.
type NewShareLink struct {
	ID       ID
	Meta     []byte
	Blob     []byte
	Verifier []byte
	Expires  time.Time
	MaxViews int
	Mail     []byte
}

// ShareLinkInfo is what the owner sees of a share: never meta, ciphertext or verifier.
type ShareLinkInfo struct {
	ID       ID
	Created  time.Time
	Expires  time.Time
	MaxViews int
	Views    []time.Time
	Failed   int
	State    string
	// Email confirmation (spec/18 MC-9): whether the share has it, codes sent, wrong codes tried.
	Email        bool
	CodesSent    int
	CodeFailures int
}

// CreateShareLink stores a share of the caller (SL-10). An expiry outside (now, now + 30 days + 1 h] is ErrInvalid,
// an id that exists ErrConflict, more than 256 open shares ErrRateLimited.
func (s *Store) CreateShareLink(ctx context.Context, id Identity, l NewShareLink) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.create_share_link($1, $2, $3, $4, $5, $6, $7)",
			uid(l.ID), l.Meta, l.Blob, l.Verifier, l.Expires, l.MaxViews, l.Mail)
		return err
	})
}

// ListShareLinks returns at most limit shares of the caller after the given id (zero for the first page), ordered
// by id, and whether more follow.
func (s *Store) ListShareLinks(ctx context.Context, id Identity, after ID, limit int) ([]ShareLinkInfo, bool, error) {
	var out []ShareLinkInfo
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "select app.purge_share_links()"); err != nil {
			return err
		}
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `
			select id, created_at, expires_at, max_views, viewed_at, failed_attempts, email, codes_sent, code_failures,
			       case when revoked_at is not null then 'revoked'
			            when failed_attempts >= 10 or code_failures >= 5 then 'locked'
			            when cardinality(viewed_at) >= max_views then 'consumed'
			            when expires_at <= now() then 'expired'
			            else 'active' end
			  from app.share_links
			 where owner_account = app.current_account_id() and ($1::uuid is null or id > $1)
			 order by id limit $2`, optUID(after), limit+1)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ShareLinkInfo, error) {
			var l ShareLinkInfo
			var u pgtype.UUID
			err := r.Scan(&u, &l.Created, &l.Expires, &l.MaxViews, &l.Views, &l.Failed, &l.Email, &l.CodesSent,
				&l.CodeFailures, &l.State)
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

// RevokeShareLink ends a share of the caller now (SL-14); a share of someone else or none at all is ErrNotFound.
func (s *Store) RevokeShareLink(ctx context.Context, id Identity, link ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.revoke_share_link($1)", uid(link))
		return err
	})
}

// OpenShareLink is the recipient's anonymous open (SL-11, SL-12, spec/18 MC-6). accessHash is
// H(LABEL("share-access") ‖ A), codeHash H(LABEL("mail-code") ‖ id ‖ code) or nil. It returns meta and ciphertext
// and counts the view; a wrong access secret is ErrForbidden (counted), a share that is gone, used up, revoked,
// locked or expired ErrNotFound, a missing or wrong code of a share with email ErrCode, a code for a share without
// email ErrInvalid.
func (s *Store) OpenShareLink(ctx context.Context, link ID, accessHash, codeHash []byte) (meta, blob []byte, err error) {
	var result string
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select * from app.open_share_link($1, $2, $3)", uid(link), accessHash, codeHash).
			Scan(&result, &meta, &blob)
	})
	if err != nil {
		return nil, nil, err
	}
	if err := linkResult(result); err != nil {
		return nil, nil, err
	}
	return meta, blob, nil
}

// linkResult maps the result of the public share- and request-link calls to the typed errors.
func linkResult(result string) error {
	switch result {
	case "ok":
		return nil
	case "denied":
		return ErrForbidden
	case "nocode", "wrong":
		return ErrCode
	case "invalid":
		return ErrInvalid
	case "nomail":
		return ErrNoMail
	case "limited":
		return ErrRateLimited
	default:
		return ErrNotFound
	}
}

// SendShareLinkCode stores the hash of a fresh code with a share with email and queues the mail (spec/18 MC-5).
// Errors as OpenShareLink, ErrNoMail for a share without email and ErrRateLimited over the limits of MC-8 and
// MC-12.
func (s *Store) SendShareLinkCode(ctx context.Context, link ID, accessHash, mailKey []byte, code string, codeHash []byte) error {
	var result string
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.send_share_link_code($1, $2, $3, $4, $5)", uid(link), accessHash, mailKey,
			code, codeHash).Scan(&result)
	})
	if err != nil {
		return err
	}
	return linkResult(result)
}

// PurgeShareLinks runs one bounded purge (SL-13) and returns the number of rows changed.
func (s *Store) PurgeShareLinks(ctx context.Context) (n int, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.purge_share_links()").Scan(&n)
	})
	return n, err
}
