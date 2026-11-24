// Package mailer is the optional mail sender of the email confirmation of share and request links (spec/18 §10,
// MC-10…MC-14). It runs in its own process (cmd symbolon-mailer) with its own database role, which can only claim
// queued jobs and report their outcome; the API server sends no mail and gets no SMTP code.
//
// For every job the mailer opens the sealed address with the job's address key (core/mailconfirm, MC-4), checks
// the address and the code again, applies its own limits per address and per hour (MC-13, which hold even when the
// API server is compromised), renders the one fixed template (MC-11) and submits it over SMTP with TLS required
// (MC-14). It logs outcomes and counts only, never addresses, codes, link ids or keys.
package mailer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// Queue is the mailer's view of the database: claim and report (store.Store as role app_mailer).
type Queue interface {
	ClaimMail(ctx context.Context, limit int) ([]store.MailJob, error)
	MailResult(ctx context.Context, job int64, outcome string) error
}

// Sender submits one rendered message.
type Sender interface {
	Send(ctx context.Context, from, to string, msg []byte) error
}

// Config is the mailer's configuration.
type Config struct {
	// Origin is the server's public origin (SYMBOLON_ORIGIN), the only instance-specific text of the template.
	Origin string
	// From is the sender address (MC-3), at the operator's domain (MC-15).
	From string
	// PerHour is the global limit of mails per hour (MC-13); zero means DefaultPerHour.
	PerHour int
	// Now is the clock (time.Now when nil); Random the source of message ids and the limit key (crypto/rand when nil).
	Now    func() time.Time
	Random io.Reader
	// Log receives outcomes and counts only.
	Log *slog.Logger
}

// Limits of the mailer (MC-13) and the batch size of a claim (MC-10).
const (
	DefaultPerHour   = 100
	PerAddressHour   = 3
	PerAddressDay    = 10
	BatchSize        = 32
	errConfigMessage = "mailer: invalid configuration"
)

// ErrConfig reports an invalid origin, sender address or limit.
var ErrConfig = errors.New(errConfigMessage)

// Mailer sends the queued code mails.
type Mailer struct {
	cfg    Config
	sender Sender
	limits *limits
}

// New checks the configuration (the origin by CheckOrigin, the sender by MC-3, a non-negative limit); the error
// names the field.
func New(cfg Config, s Sender) (*Mailer, error) {
	if err := CheckOrigin(cfg.Origin); err != nil {
		return nil, fmt.Errorf("%w: origin must be an https origin without path", err)
	}
	if mailconfirm.CheckAddress(cfg.From) != nil {
		return nil, fmt.Errorf("%w: sender must be an email address", ErrConfig)
	}
	if cfg.PerHour < 0 {
		return nil, fmt.Errorf("%w: negative limit", ErrConfig)
	}
	if cfg.PerHour == 0 {
		cfg.PerHour = DefaultPerHour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Random == nil {
		cfg.Random = rand.Reader
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Mailer{cfg: cfg, sender: s, limits: newLimits(cfg.Random, cfg.PerHour)}, nil
}

// Run processes one batch of q per tick until ctx ends. Errors of the queue are logged; the next tick tries again.
func (m *Mailer) Run(ctx context.Context, q Queue, tick <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			if _, err := m.Once(ctx, q); err != nil {
				m.cfg.Log.WarnContext(ctx, "mail queue failed", "err", err)
			}
		}
	}
}

// Once claims at most BatchSize jobs, sends them and reports every outcome. It returns the outcomes counted by
// kind; a failing report stops the batch (the job stays claimed and expires).
func (m *Mailer) Once(ctx context.Context, q Queue) (map[string]int, error) {
	jobs, err := q.ClaimMail(ctx, BatchSize)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, j := range jobs {
		outcome := m.process(ctx, j)
		if err := q.MailResult(ctx, j.ID, outcome); err != nil {
			return counts, err
		}
		counts[outcome]++
	}
	if len(jobs) > 0 {
		m.cfg.Log.InfoContext(ctx, "mail batch", "sent", counts[store.MailSent], "failed", counts[store.MailFailed],
			"limited", counts[store.MailLimited], "invalid", counts[store.MailInvalid])
	}
	return counts, nil
}

// kinds maps the queue's link kinds to the kind byte of the sealed address.
var kinds = map[int]byte{store.MailKindShare: mailconfirm.KindShare, store.MailKindRequest: mailconfirm.KindRequest}

// process sends one job and returns its outcome. Nothing of the job is logged.
func (m *Mailer) process(ctx context.Context, j store.MailJob) string {
	kind, ok := kinds[j.Kind]
	if !ok {
		return store.MailInvalid
	}
	address, err := mailconfirm.Open(j.MailKey, kind, j.Link, j.Sealed)
	if err != nil {
		return store.MailInvalid
	}
	if mailconfirm.CheckCode(j.Code) != nil {
		return store.MailInvalid
	}
	now := m.cfg.Now()
	if !m.limits.allow(address, now) {
		return store.MailLimited
	}
	msg := Render(Message{Origin: m.cfg.Origin, From: m.cfg.From, To: address, Kind: kind, Code: j.Code, Date: now,
		ID: messageID(m.cfg.Random)})
	if err := m.sender.Send(ctx, m.cfg.From, address, msg); err != nil {
		return store.MailFailed
	}
	return store.MailSent
}
