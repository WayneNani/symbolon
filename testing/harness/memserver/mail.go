package memserver

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/sync"
)

// Email confirmation of share and request links (spec/18 §10), as server/ and an honest mailer enforce it together:
// the sealed address is stored with the link and never returned; a code request with the right access secret
// stores a fresh code (MC-5) under the limits of MC-8 and MC-12, and the in-memory mailer opens the address with the
// given K_mail and appends the mail to the outbox (Server.Mails); opens and submissions of a link with email need
// the current code (MC-6, MC-7), and the fifth wrong code locks the link. The mailer's own per-address limits
// (MC-13) are tested in server/internal/mailer.

// Limits of server/ (spec/18 MC-7, MC-8, MC-12).
const (
	MaxCodeFailures   = 5
	MaxCodesPerLink   = 10
	CodeSpacing       = 60
	CodeLifetime      = 10 * 60
	CodeFormLifetime  = 60 * 60
	MaxCodesPerOwner  = 20
	MaxQueuedMailJobs = 200
	ownerWindow       = 24 * 3600
)

// ErrCode is the error of an open or submission of a link with email without the current code or with a wrong one
// (server/: Unauthenticated).
var ErrCode = errors.New("memserver: email code missing, expired or wrong")

// ErrNoMail is the error of a code request for a link without email, or of a link with email while email
// confirmation is off (server/: FailedPrecondition).
var ErrNoMail = errors.New("memserver: no email confirmation")

// Mail is one mail of the in-memory mailer: what the real mailer puts into its fixed template.
type Mail struct {
	Kind    byte
	Link    logs.ID
	Address string
	Code    string
	Sent    uint64
}

// mailJob is what the per-owner and global limits count (the queue rows of server/).
type mailJob struct {
	owner   logs.ID
	created uint64
}

// gate is the email state of one link.
type gate struct {
	sealed   []byte // E; nil for a link without email or after the link ended
	email    bool
	codeHash []byte // hash of the current code; nil for none
	issued   uint64
	until    uint64
	sent     int
	failures int
}

// newGate checks a sealed address of a create request (MC-4: empty or SealedSize bytes) against the server's switch.
func (s *Server) newGate(sealed []byte) (gate, error) {
	if len(sealed) == 0 {
		return gate{}, nil
	}
	if len(sealed) != mailconfirm.SealedSize {
		return gate{}, sync.ErrInvalid
	}
	if s.noMail {
		return gate{}, ErrNoMail
	}
	return gate{sealed: bytes.Clone(sealed), email: true}, nil
}

// locked reports whether the fifth wrong code locked the link.
func (g *gate) locked() bool { return g.failures >= MaxCodeFailures }

// check is MC-6 after the access check: nil for a link without email and no code, or for the right current code.
func (g *gate) check(id logs.ID, code string, now uint64) error {
	if !g.email {
		if code != "" {
			return sync.ErrInvalid
		}
		return nil
	}
	if !g.current(code, now) {
		return ErrCode
	}
	h := mailconfirm.CodeHash(id, code)
	if subtle.ConstantTimeCompare(h[:], g.codeHash) != 1 {
		g.failures++
		return ErrCode
	}
	return nil
}

// current reports whether a code was given and one is current.
func (g *gate) current(code string, now uint64) bool {
	if code == "" {
		return false
	}
	if g.codeHash == nil {
		return false
	}
	return g.until > now
}

// end drops the sealed address and the code with the end of the link (MC-9).
func (g *gate) end() { g.sealed, g.codeHash = nil, nil }

// sendCode is MC-5 after the access check: limits, a fresh code, the mail.
func (s *Server) sendCode(g *gate, owner logs.ID, kind byte, id logs.ID, mailKey []byte) error {
	if s.noMail {
		return ErrNoMail
	}
	if !g.email {
		return ErrNoMail
	}
	now := s.now()
	if g.sent >= MaxCodesPerLink {
		return sync.ErrRateLimited
	}
	if g.sent > 0 {
		if g.issued+CodeSpacing > now {
			return sync.ErrRateLimited
		}
	}
	if !s.queueMail(owner, now) {
		return sync.ErrRateLimited
	}
	code := mailconfirm.NewCode()
	h := mailconfirm.CodeHash(id, code)
	g.codeHash, g.issued, g.until = h[:], now, now+CodeLifetime
	g.sent++
	// the honest mailer: a wrong K_mail or an address that fails MC-3 sends nothing
	if address, err := mailconfirm.Open(mailKey, kind, id, g.sealed); err == nil {
		s.mails = append(s.mails, Mail{Kind: kind, Link: id, Address: address, Code: code, Sent: now})
	}
	return nil
}

// queueMail applies the per-owner and global limits of MC-12 and records the job.
func (s *Server) queueMail(owner logs.ID, now uint64) bool {
	s.mailJobs = slices.DeleteFunc(s.mailJobs, func(j mailJob) bool { return j.created+ownerWindow <= now })
	own, queued := 0, 0
	for _, j := range s.mailJobs {
		if j.owner == owner {
			own++
		}
		if j.created+CodeLifetime > now {
			queued++ // the in-memory mailer sends at once; this counts jobs a slow mailer would still hold
		}
	}
	if own >= MaxCodesPerOwner {
		return false
	}
	if queued >= MaxQueuedMailJobs {
		return false
	}
	s.mailJobs = append(s.mailJobs, mailJob{owner: owner, created: now})
	return true
}

// Mails returns the mails the in-memory mailer sent, oldest first.
func (s *Server) Mails() []Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.mails)
}

// DisableMailConfirm switches email confirmation off (SYMBOLON_MAIL_CONFIRM unset, MC-16): links with email and code
// requests are refused with ErrNoMail.
func (s *Server) DisableMailConfirm() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noMail = true
}
