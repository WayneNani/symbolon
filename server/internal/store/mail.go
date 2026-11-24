package store

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The mail queue of the email confirmation (spec/18 §10, migration 00020). The API server fills it through the code
// requests of sharelink.go and requestlink.go; the separate mailer connects as app_mailer and can only claim jobs and
// report their outcome. Both run without an account identity.

// Mail-job outcomes the mailer reports (MC-10).
const (
	MailSent    = "sent"
	MailFailed  = "failed"
	MailLimited = "limited"
	MailInvalid = "invalid"
)

// Link kinds of a mail job (spec/18 MC-4).
const (
	MailKindShare   = 1
	MailKindRequest = 2
)

// MailJob is one claimed job: the link kind and id (the associated data of the sealed address), the sealed address,
// the address key and the code. The mailer keeps it in memory only while sending.
type MailJob struct {
	ID      int64
	Kind    int
	Link    ID
	Sealed  []byte
	MailKey []byte
	Code    string
	Expires time.Time
}

// ClaimMail claims at most limit (at most 32) queued jobs that have not expired; a claimed job is never handed out
// again (MC-10).
func (s *Store) ClaimMail(ctx context.Context, limit int) ([]MailJob, error) {
	var out []MailJob
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		// A failed query surfaces as the error of CollectRows.
		rows, _ := tx.Query(ctx, "select id, kind, link_id, sealed, mail_key, code, expires_at from app.claim_mail($1)",
			int32(min(limit, math.MaxInt32))) //nolint:gosec // G115: bounded above
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (MailJob, error) {
			var j MailJob
			var link pgtype.UUID
			err := r.Scan(&j.ID, &j.Kind, &link, &j.Sealed, &j.MailKey, &j.Code, &j.Expires)
			j.Link = link.Bytes
			return j, err
		})
		return err
	})
	return out, err
}

// MailResult records the outcome of a claimed job and wipes its secrets (MC-9, MC-10).
func (s *Store) MailResult(ctx context.Context, job int64, outcome string) error {
	return s.tx(ctx, nil, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.mail_result($1, $2)", job, outcome)
		return err
	})
}

// PurgeMailJobs runs one bounded purge of the queue (MC-9) and returns the number of rows changed.
func (s *Store) PurgeMailJobs(ctx context.Context) (n int, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.purge_mail_jobs()").Scan(&n)
	})
	return n, err
}
