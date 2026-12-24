package translog

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
)

const (
	// maxAnswer bounds the answer to add-checkpoint (WP-1).
	maxAnswer = 16 << 10
	userAgent = "symbolon"
)

// errAnswer is an answer of a witness that is too long or not what tlog-witness says.
var errAnswer = errors.New("unexpected answer of the witness")

// target is a push witness with what the signer knows about it. Only its own push goroutine uses it.
type target struct {
	Witness
	old     uint64    // the size it co-signed last (WP-2)
	next    time.Time // no call before
	refresh time.Time // the time of the next call without growth
}

// loadTargets sets up the push witnesses once: their last sizes and times come from the stored records, so that a
// restart neither forgets them nor calls them early.
func (s *Signer) loadTargets(ctx context.Context) error {
	if s.targets != nil {
		return nil
	}
	records, err := s.log.Records(ctx)
	if err != nil {
		return err
	}
	targets := []*target{}
	for _, w := range s.log.cfg.Witnesses {
		if w.URL == "" {
			continue
		}
		t := &target{Witness: w, next: s.log.cfg.Now()}
		for _, r := range records {
			if r.Name == w.Name() {
				last := time.Unix(r.Time, 0)
				t.old, t.refresh = uint64(r.Size), last.Add(refreshInterval) //nolint:gosec // G115: size >= 1 in the database
				t.next = later(t.next, last.Add(s.pushInterval))
			}
		}
		t.next = t.next.Add(jitter())
		targets = append(targets, t)
	}
	s.targets = targets
	return nil
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// jitter returns a random delay below maxJitter. Tests replace it.
var jitter = func() time.Duration {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails
	return time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(maxJitter))
}

// push sends a checkpoint to a witness if it is due: it grew, or the last call failed or lies refreshInterval back. Every
// call counts against the budget of WP-1, also the second one after a 409.
func (s *Signer) push(ctx context.Context, t *target, n tlog.Note) {
	now := s.log.cfg.Now()
	if now.Before(t.next) || n.Size <= t.old && now.Before(t.refresh) {
		return
	}
	calls, err := s.submit(ctx, t, n)
	t.next, t.refresh = now.Add(time.Duration(calls)*s.pushInterval+jitter()), now
	switch {
	case errors.Is(err, errOtherTree):
		s.logger.ErrorContext(ctx, "ALARM: "+err.Error(), "witness", t.Name(), "size", n.Size)
	case err != nil:
		s.logger.WarnContext(ctx, "checkpoint not co-signed", "witness", t.Name(), "size", n.Size, "err", err)
	default:
		t.old, t.refresh = n.Size, now.Add(refreshInterval)
		s.logger.InfoContext(ctx, "checkpoint co-signed", "witness", t.Name(), "size", n.Size)
	}
}

// submit sends a checkpoint with add-checkpoint and stores the co-signatures through the checks of TL-14. A 409 names
// the size the witness has; the proof then starts there, once. It returns the number of calls.
func (s *Signer) submit(ctx context.Context, t *target, n tlog.Note) (int, error) {
	status, body, err := s.addCheckpoint(ctx, t, n)
	calls := 1
	if err == nil && status == http.StatusConflict {
		size, perr := strconv.ParseUint(strings.TrimSuffix(string(body), "\n"), 10, 63)
		if perr != nil {
			return calls, errAnswer
		}
		if size > n.Size || size == t.old { // more than was ever signed, or another root at the size it was asked from
			return calls, errOtherTree
		}
		t.old = size
		status, body, err = s.addCheckpoint(ctx, t, n)
		calls++
	}
	if err != nil {
		return calls, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnprocessableEntity:
		return calls, errOtherTree
	default: // 403 and 404: the witness does not know the log key or the origin
		return calls, fmt.Errorf("status %d", status)
	}
	if _, err = s.log.Add(ctx, t.Name(), append(n.Encode(), body...)); errors.Is(err, ErrInput) {
		err = errAnswer // no valid line of every key, or a wrong clock
	}
	return calls, err
}

// addCheckpoint is one add-checkpoint request (tlog-witness): the size the witness has, the proof from there (WP-4), and
// the signed checkpoint.
func (s *Signer) addCheckpoint(ctx context.Context, t *target, n tlog.Note) (int, []byte, error) {
	var proof []tlog.Hash
	if t.old > 0 {
		var err error
		if proof, err = s.log.Proof(ctx, t.old, n.Size); err != nil {
			return 0, nil, err
		}
	}
	body := fmt.Appendf(nil, "old %d\n", t.old)
	for _, h := range proof {
		body = append(base64.StdEncoding.AppendEncode(body, h[:]), '\n')
	}
	body = append(append(body, '\n'), n.Encode()...)
	return s.do(ctx, http.MethodPost, t.URL+"/add-checkpoint", body, maxAnswer)
}

// do sends a request and reads at most limit bytes of the answer (errAnswer for more).
func (s *Signer) do(ctx context.Context, method, url string, body []byte, limit int64) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	res, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return 0, nil, err
	}
	if int64(len(b)) > limit {
		return 0, nil, errAnswer
	}
	return res.StatusCode, b, nil
}

// anchors are the checkpoints the push witnesses co-signed last, from their monitoring endpoints (LK-3b).
type anchors struct {
	at     time.Time
	found  []tlog.Checkpoint
	failed bool // a witness did not answer, or not with a checkpoint that the log key signed and it co-signed
}

// fetchAnchors asks every push witness for its newest co-signed checkpoint, which carries the line of the log key. A 404 means that the witness has none or
// offers no such endpoint.
func (s *Signer) fetchAnchors(ctx context.Context) anchors {
	var a anchors
	origin := s.log.cfg.Origin
	h := crypto.Hash([]byte(origin))
	for _, w := range s.log.cfg.Witnesses {
		if w.URL == "" {
			continue
		}
		status, body, err := s.do(ctx, http.MethodGet, w.URL+"/"+hex.EncodeToString(h[:])+"/checkpoint", nil, tlog.MaxNote)
		if err == nil && status == http.StatusNotFound {
			continue
		}
		n, err := tlog.ParseNote(body, origin) // no answer is no note
		if signed, _ := n.CheckLog(s.log.key); err == nil && !signed {
			err = errAnswer // a witness cannot stop the signer with a tree it invented
		}
		if err == nil {
			_, err = n.Cosigned(w.Cosigner, uint64(s.log.cfg.Now().Unix())) //nolint:gosec // G115: a clock after 1970
		}
		if err != nil {
			a.failed = true
		} else if n.Size > 0 { // the empty tree vouches for nothing
			a.found = append(a.found, n.Checkpoint)
		}
	}
	return a
}
