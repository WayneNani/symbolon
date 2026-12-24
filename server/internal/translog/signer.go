package translog

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/filelock"
	"github.com/WayneNani/symbolon/server/internal/push"
	"github.com/WayneNani/symbolon/server/internal/store"
)

const (
	// Tick is how often the signer looks at the tree; most rounds only compare it with the lock.
	Tick = 10 * time.Second
	// SignInterval is the least time between two signatures of growing sizes (LK-3).
	SignInterval = 5 * time.Minute
	// MinPushInterval is the least and the default time between two calls to one witness (WP-1: at most 96 a day).
	MinPushInterval = 15 * time.Minute
	// refreshInterval is the time after which a checkpoint that did not grow is sent again (WP-1).
	refreshInterval = 4 * time.Hour
	// maxJitter bounds the random delay of a call (WP-1).
	maxJitter = 2 * time.Minute
)

// Reasons not to sign. The first three mean that the log key may have signed another tree than the database holds: after a
// restore, or with a stolen key. The way out is a new generation (docs/betrieb.md).
var (
	errLock        = errors.New("the tree does not extend the newest signed checkpoint")
	errAnchor      = errors.New("the tree does not extend the checkpoint a witness co-signed")
	errOtherTree   = errors.New("the witness co-signed another tree")
	errUnconfirmed = errors.New("the consistency lock is missing and no witness vouches for the tree: compare it with a " +
		"device (symbolon-admin tlog), then run symbolon-admin tlog resume")
)

// Signer signs the checkpoints of a Log and pushes them to its witnesses. An instance runs one: it works only while it
// holds an advisory lock in the database and a file lock next to the consistency lock (LK-3).
type Signer struct {
	log          *Log
	lock         string // the lock file (LK-3a)
	pushInterval time.Duration
	client       *http.Client
	logger       *slog.Logger

	held     *store.SignerLock // nil while another process may sign
	release  func()            // releases the file lock
	signed   time.Time         // when a new size was signed last
	anchors  anchors
	targets  []*target
	reported struct { // the last complaint
		text string
		at   time.Time
	}
}

// NewSigner returns the signer of a log that has a key. dir is the directory of the consistency lock, pushInterval the
// time between two calls to one witness. client is nil but in tests.
func NewSigner(l *Log, dir string, pushInterval time.Duration, client *http.Client, logger *slog.Logger) *Signer {
	if client == nil {
		client = push.NewClient(true, nil) // the operator's own URLs: a witness may be in the LAN
	}
	return &Signer{log: l, lock: lockPath(dir, l.cfg.Origin), pushInterval: pushInterval, client: client, logger: logger}
}

// Run works on every tick until ctx ends.
func (s *Signer) Run(ctx context.Context, tick <-chan time.Time) {
	defer s.drop()
	for {
		s.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
	}
}

// round offers the newest checkpoint that passes the lock and pushes it. Without one it offers none, so that nobody
// co-signs a tree the database no longer holds.
func (s *Signer) round(ctx context.Context) {
	n, err := s.sign(ctx)
	s.log.checkpoint.Store(n)
	if err != nil {
		s.report(ctx, err)
	}
	if n == nil {
		return
	}
	if err := s.loadTargets(ctx); err != nil {
		s.report(ctx, err)
		return
	}
	var wg sync.WaitGroup
	for _, t := range s.targets {
		wg.Go(func() { s.push(ctx, t, *n) })
	}
	wg.Wait()
}

// report logs why nothing was signed, the same reason at most once per push interval.
func (s *Signer) report(ctx context.Context, err error) {
	now := s.log.cfg.Now()
	if err.Error() == s.reported.text && now.Sub(s.reported.at) < s.pushInterval {
		return
	}
	s.reported.text, s.reported.at = err.Error(), now
	if errors.Is(err, errLock) || errors.Is(err, errAnchor) {
		s.logger.ErrorContext(ctx, "ALARM: transparency log not signed", "err", err, "origin", s.log.cfg.Origin)
		return
	}
	s.logger.WarnContext(ctx, "transparency log not signed", "err", err, "origin", s.log.cfg.Origin)
}

// sign returns the newest checkpoint this process may offer: the current tree if it grew and the signing interval
// passed, else the one of the lock again (an Ed25519 signature is always the same). Nil without an error: another
// process signs, or the tree is empty.
func (s *Signer) sign(ctx context.Context) (*tlog.Note, error) {
	if ok, err := s.hold(ctx); !ok {
		return nil, err
	}
	next, err := readLock(s.lock, s.log.cfg.Origin)
	missing := errors.Is(err, fs.ErrNotExist)
	if missing {
		next = tlog.Checkpoint{Origin: s.log.cfg.Origin, Root: tlog.EmptyRoot()}
	} else if err != nil {
		return nil, err
	}
	var head tlog.Checkpoint
	err = s.log.at(ctx, func(t *tlog.Tree, h tlog.Checkpoint) error {
		head = h
		if !prefix(t, h, next) {
			return errLock
		}
		return nil
	})
	if err != nil || head.Size == 0 {
		return nil, err
	}
	if err := s.anchored(ctx, missing); err != nil {
		return nil, err
	}
	if missing {
		if err := s.vouched(ctx); err != nil {
			return nil, err
		}
	}
	if now := s.log.cfg.Now(); missing || head.Size > next.Size && now.Sub(s.signed) >= SignInterval {
		next = head
		if err := writeLock(s.lock, next); err != nil { // LK-3a: before the signature
			return nil, err
		}
		s.signed = now
	}
	line, err := tlog.Sign(s.log.cfg.Key, next, 0)
	if err != nil {
		return nil, err
	}
	return &tlog.Note{Checkpoint: next, Lines: []tlog.Line{line}}, nil
}

// hold makes this process the signer, or reports false while another one is.
func (s *Signer) hold(ctx context.Context) (bool, error) {
	if s.held != nil {
		if s.held.Held(ctx) == nil {
			return true, nil
		}
		s.drop()
	}
	held, err := s.log.cfg.Store.LockTreeSigner(ctx)
	if held == nil {
		return false, err
	}
	release, err := filelock.Try(s.lock + ".held")
	if err != nil {
		held.Close(ctx)
		return false, err
	}
	s.held, s.release = held, release
	return true, nil
}

// drop gives up the locks and, with them, the checkpoint.
func (s *Signer) drop() {
	s.log.checkpoint.Store(nil)
	if s.held == nil {
		return
	}
	s.release()
	s.held.Close(context.Background())
	s.held = nil
}

// anchored refuses a tree that does not extend what a witness co-signed last (LK-3b, LK-3c). It asks the witnesses after
// the start, and again while one of them did not answer or the lock is missing.
func (s *Signer) anchored(ctx context.Context, missing bool) error {
	now := s.log.cfg.Now()
	if s.anchors.at.IsZero() || (missing || s.anchors.failed) && now.Sub(s.anchors.at) >= s.pushInterval {
		s.anchors = s.fetchAnchors(ctx)
		s.anchors.at = now
	}
	for _, c := range s.anchors.found {
		if err := s.check(ctx, c, errAnchor); err != nil {
			return err
		}
	}
	return nil
}

// vouched decides whether the log key may sign although the lock is missing (LK-3b): only if there is a co-signed
// checkpoint (anchored) and every push witness answered for it, or the operator confirmed the tree. It never sends a
// signed checkpoint to try.
func (s *Signer) vouched(ctx context.Context) error {
	if len(s.anchors.found) > 0 && !s.anchors.failed {
		return nil
	}
	size, root, err := s.log.cfg.Store.TakeTreeResume(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return errUnconfirmed
	}
	if err != nil {
		return err
	}
	c := tlog.Checkpoint{Origin: s.log.cfg.Origin, Size: uint64(size), Root: tlog.Hash(root)} //nolint:gosec // G115: size >= 0 in the database
	return s.check(ctx, c, errUnconfirmed)
}

// check returns otherwise unless c is the head of a prefix of the tree.
func (s *Signer) check(ctx context.Context, c tlog.Checkpoint, otherwise error) error {
	ok, err := s.log.holds(ctx, c)
	if err == nil && !ok {
		return otherwise
	}
	return err
}
