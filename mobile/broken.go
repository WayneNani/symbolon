package mobile

import "sync"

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

// SetQuestionListener sets the listener for questions about damaged changes; nil removes it.
func (x *App) SetQuestionListener(l QuestionListener) { x.q.set(l) }

// BrokenChain returns the open question, null without one. It does not wait for the operation that asks.
func (x *App) BrokenChain() (string, error) { return asJSON(x.b.GetBrokenChain()) }

// AnswerBrokenChain answers the open question id; only an explicit choice of the user may confirm. CodeNotFound: it is
// closed already, for example by a lock.
func (x *App) AnswerBrokenChain(id string, confirmed bool) error {
	return x.b.AnswerBrokenChain(id, confirmed)
}
