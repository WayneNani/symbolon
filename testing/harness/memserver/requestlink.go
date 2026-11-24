package memserver

import (
	"bytes"
	"context"
	"crypto/subtle"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sync"
)

// Request links (spec/18 §7), as server/ enforces them: the terms are parsed strictly and their expiry (at most
// MaxLifetime plus one hour ahead) and submission limit are enforced; open and submit need the right access secret,
// 10 wrong ones lock the request; the last allowed submission ends it; the owner revokes, reads the inbox and
// deletes submissions; at most 32 open and 128 stored requests per account; rows ended more than 30 days ago go.

// Request-link limits of server/.
const (
	MaxOpenRequestLinks   = 32
	MaxStoredRequestLinks = 128
	MaxRequestLinkFailure = 10
	requestRetention      = 30 * 24 * 3600
)

type requestLink struct {
	owner       logs.ID
	terms       []byte
	blob        []byte
	verifier    [32]byte
	state       []byte
	created     uint64
	expires     uint64
	max         int
	submissions int
	subs        []RequestSubmission
	failed      int
	revoked     bool
	ended       uint64 // 0 while open
	gate        gate
}

// RequestLinkInfo is what the owner sees of a request.
type RequestLinkInfo struct {
	ID             logs.ID
	Created        uint64
	Expires        uint64
	MaxSubmissions int
	Submissions    int
	Pending        int
	Failed         int
	State          string
	Email          bool
	CodesSent      int
	CodeFailures   int
}

// RequestSubmission is one stored submission.
type RequestSubmission struct {
	Seq      int
	Received uint64
	Enc      []byte
	Ct       []byte
}

func (l *requestLink) status(now uint64) string {
	switch {
	case l.revoked:
		return "revoked"
	case l.failed >= MaxRequestLinkFailure:
		return "locked"
	case l.gate.locked():
		return "locked"
	case l.submissions >= l.max:
		return "used"
	case l.expires <= now:
		return "expired"
	}
	return "active"
}

func (l *requestLink) end(now uint64) {
	l.blob = nil
	l.gate.end()
	if l.ended == 0 {
		l.ended = now
	}
}

// purgeRequests ends expired requests and deletes rows that ended more than 30 days ago (RL-13).
func (s *Server) purgeRequests() {
	now := s.now()
	for id, l := range s.reqLinks {
		if l.blob != nil && l.expires <= now {
			l.blob, l.ended = nil, l.expires
			l.gate.end()
		}
		if l.ended != 0 && l.ended+requestRetention < now {
			delete(s.reqLinks, id)
		}
	}
}

// CreateRequestLink stores a request of the session's account; mail is the sealed address of a request with email
// (spec/18 MC-4), nil otherwise.
func (c *Session) CreateRequestLink(_ context.Context, id logs.ID, terms, blob, verifier, state, mail []byte) error {
	defer c.lock()()
	c.s.purgeRequests()
	t, err := requestlink.ParseTerms(terms)
	if err != nil {
		return sync.ErrInvalid
	}
	now := c.s.now()
	if !bytes.Equal(t.ID, id[:]) || t.Expires <= now || t.Expires > now+requestlink.MaxLifetime+shareClockSkew {
		return sync.ErrInvalid
	}
	if len(verifier) != 32 || len(blob) < requestlink.MinBlob || len(blob) > requestlink.MaxBlob ||
		len(state) < 1 || len(state) > requestlink.MaxState {
		return sync.ErrInvalid
	}
	g, err := c.s.newGate(mail)
	if err != nil {
		return err
	}
	if _, ok := c.s.reqLinks[id]; ok {
		return sync.ErrConflict
	}
	open, stored := 0, 0
	for _, l := range c.s.reqLinks {
		if l.owner != c.account {
			continue
		}
		stored++
		if l.blob != nil && l.expires > now {
			open++
		}
	}
	if open >= MaxOpenRequestLinks || stored >= MaxStoredRequestLinks {
		return sync.ErrRateLimited
	}
	l := &requestLink{owner: c.account, terms: bytes.Clone(terms), blob: bytes.Clone(blob), state: bytes.Clone(state),
		created: now, expires: t.Expires, max: int(t.MaxSubmissions), gate: g} //nolint:gosec // G115: 1…10 (ParseTerms)
	copy(l.verifier[:], verifier)
	c.s.reqLinks[id] = l
	c.s.write()
	return nil
}

// ListRequestLinks returns the session's requests ordered by id.
func (c *Session) ListRequestLinks(_ context.Context) ([]RequestLinkInfo, error) {
	defer c.lock()()
	c.s.purgeRequests()
	now := c.s.now()
	var out []RequestLinkInfo
	for id, l := range c.s.reqLinks {
		if l.owner == c.account {
			out = append(out, RequestLinkInfo{ID: id, Created: l.created, Expires: l.expires, MaxSubmissions: l.max,
				Submissions: l.submissions, Pending: len(l.subs), Failed: l.failed, State: l.status(now),
				Email: l.gate.email, CodesSent: l.gate.sent, CodeFailures: l.gate.failures})
		}
	}
	slices.SortFunc(out, func(a, b RequestLinkInfo) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return out, nil
}

// RequestInbox returns the stored state of a request of the session's account and its pending submissions.
func (c *Session) RequestInbox(_ context.Context, id logs.ID) ([]byte, []RequestSubmission, error) {
	defer c.lock()()
	l, ok := c.s.reqLinks[id]
	if !ok || l.owner != c.account {
		return nil, nil, sync.ErrNotFound
	}
	out := make([]RequestSubmission, 0, len(l.subs))
	for _, x := range l.subs {
		out = append(out, RequestSubmission{Seq: x.Seq, Received: x.Received, Enc: bytes.Clone(x.Enc), Ct: bytes.Clone(x.Ct)})
	}
	return bytes.Clone(l.state), out, nil
}

// DeleteRequestSubmission removes one pending submission of a request of the session's account.
func (c *Session) DeleteRequestSubmission(_ context.Context, id logs.ID, seq int) error {
	defer c.lock()()
	l, ok := c.s.reqLinks[id]
	if !ok || l.owner != c.account {
		return sync.ErrNotFound
	}
	i := slices.IndexFunc(l.subs, func(x RequestSubmission) bool { return x.Seq == seq })
	if i < 0 {
		return sync.ErrNotFound
	}
	l.subs = slices.Delete(l.subs, i, i+1)
	c.s.write()
	return nil
}

// RevokeRequestLink ends a request of the session's account; pending submissions stay.
func (c *Session) RevokeRequestLink(_ context.Context, id logs.ID) error {
	defer c.lock()()
	l, ok := c.s.reqLinks[id]
	if !ok || l.owner != c.account {
		return sync.ErrNotFound
	}
	l.revoked = true
	l.end(c.s.now())
	c.s.write()
	return nil
}

// requestAccess checks the access secret of an open request (RL-12): gone is ErrNotFound, a wrong secret is
// counted and ErrForbidden.
func (s *Server) requestAccess(id logs.ID, access []byte) (*requestLink, error) {
	s.purgeRequests()
	l, ok := s.reqLinks[id]
	now := s.now()
	if !ok || l.blob == nil || l.expires <= now {
		return nil, sync.ErrNotFound
	}
	v := requestlink.Verifier(access)
	if subtle.ConstantTimeCompare(v[:], l.verifier[:]) != 1 {
		l.failed++
		if l.failed >= MaxRequestLinkFailure {
			l.end(now)
		}
		return nil, sync.ErrForbidden
	}
	return l, nil
}

// requestGate is MC-6 for a request after the access check; the fifth wrong code ends it.
func (s *Server) requestGate(l *requestLink, id logs.ID, code string) error {
	now := s.now()
	err := l.gate.check(id, code, now)
	if l.gate.locked() {
		l.end(now)
	}
	return err
}

// OpenRequestLink is the submitter page's fetch; any session (also an anonymous one) may call it. code is the mailed
// code of a request with email (spec/18 MC-6), "" otherwise; the right one is extended for the submission (MC-7).
func (c *Session) OpenRequestLink(_ context.Context, id logs.ID, access []byte, code string) (terms, blob []byte, err error) {
	defer c.lock()()
	l, err := c.s.requestAccess(id, access)
	if err != nil {
		return nil, nil, err
	}
	if err := c.s.requestGate(l, id, code); err != nil {
		return nil, nil, err
	}
	if l.gate.email {
		l.gate.until = l.gate.issued + CodeFormLifetime
	}
	return bytes.Clone(l.terms), bytes.Clone(l.blob), nil
}

// SubmitRequestLink stores a submission; the last allowed one ends the request. code as for the open; it is used.
func (c *Session) SubmitRequestLink(_ context.Context, id logs.ID, access []byte, code string, enc, ct []byte) error {
	defer c.lock()()
	if len(enc) != requestlink.EncSize || len(ct) < requestlink.MinCiphertext || len(ct) > requestlink.MaxCiphertext {
		return sync.ErrInvalid
	}
	l, err := c.s.requestAccess(id, access)
	if err != nil {
		return err
	}
	if err := c.s.requestGate(l, id, code); err != nil {
		return err
	}
	l.gate.codeHash = nil
	now := c.s.now()
	l.submissions++
	l.subs = append(l.subs, RequestSubmission{Seq: l.submissions, Received: now, Enc: bytes.Clone(enc), Ct: bytes.Clone(ct)})
	if l.submissions >= l.max {
		l.end(now)
	}
	c.s.write()
	return nil
}

// SendRequestLinkCode is the code request of a request with email (spec/18 MC-5); any session may call it.
func (c *Session) SendRequestLinkCode(_ context.Context, id logs.ID, access, mailKey []byte) error {
	defer c.lock()()
	l, err := c.s.requestAccess(id, access)
	if err != nil {
		return err
	}
	if err := c.s.sendCode(&l.gate, l.owner, mailconfirm.KindRequest, id, mailKey); err != nil {
		return err
	}
	c.s.write()
	return nil
}

// cloneRequests copies the request links for Clone.
func cloneRequests(in map[logs.ID]*requestLink) map[logs.ID]*requestLink {
	out := make(map[logs.ID]*requestLink, len(in))
	for id, l := range in {
		cp := *l
		cp.subs = slices.Clone(l.subs)
		out[id] = &cp
	}
	return out
}
