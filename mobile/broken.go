package mobile

import (
	"sync"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// The question of a running operation about a vault whose changes do not validate (spec 04 HD-12, internal/vaultapp
// broken.go): may its new key name the end of these changes?

// QuestionListener is told when such a question opens (open true) or closes. It must not call back into the App
// synchronously.
type QuestionListener interface {
	QuestionChanged(open bool)
}

// questions passes the changes to the listener, which the app sets after Open.
type questions struct {
	mu sync.Mutex
	l  QuestionListener
}

func (q *questions) set(l QuestionListener) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.l = l
}

func (q *questions) changed(open bool) {
	q.mu.Lock()
	l := q.l
	q.mu.Unlock()
	if l != nil {
		l.QuestionChanged(open)
	}
}

// BrokenChain is an open question. Change and Hash are the end of the changes as the server states it.
type BrokenChain struct {
	ID     string
	Vault  string
	Change int64
	Hash   string
	// Reason is "malformed" (something that is no change) or "invalid" (a change that does not fit).
	Reason string
}

// SetQuestionListener sets the listener for questions about damaged changes; nil removes it.
func (x *App) SetQuestionListener(l QuestionListener) { x.q.set(l) }

// BrokenChain returns the open question, nil without one. It does not wait for the operation that asks.
func (x *App) BrokenChain() (*BrokenChain, error) {
	q, err := x.b.GetBrokenChain()
	if err != nil {
		return nil, err
	}
	return brokenChain(q), nil
}

func brokenChain(q *vaultapp.BrokenChain) *BrokenChain {
	if q == nil {
		return nil
	}
	change := int64(q.Change) //nolint:gosec // G115: a head seq
	return &BrokenChain{ID: q.ID, Vault: q.Vault, Change: change, Hash: q.Hash, Reason: q.Reason}
}

// AnswerBrokenChain answers the open question id; only an explicit choice of the user may confirm. CodeNotFound: it is
// closed already, for example by a lock.
func (x *App) AnswerBrokenChain(id string, confirmed bool) error {
	return x.b.AnswerBrokenChain(id, confirmed)
}
