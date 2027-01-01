package mobile

import (
	"testing"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

type heard struct{ open []bool }

func (h *heard) QuestionChanged(open bool) { h.open = append(h.open, open) }

// TestBrokenChain (04 HD-12): there is no question without cause, its listener may be missing, and an answer without a
// question is refused.
func TestBrokenChain(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	q, err := read[*vaultapp.BrokenChain](p.app.BrokenChain())
	must(t, err)
	if q != nil {
		t.Fatalf("question %+v", q)
	}
	wantCode(t, p.app.AnswerBrokenChain("1", true), vaultapp.CodeNotFound)
	h := &heard{}
	p.app.q.changed(true) // nobody listens
	p.app.SetQuestionListener(h)
	p.app.q.changed(true)
	p.app.q.changed(false)
	p.app.SetQuestionListener(nil)
	p.app.q.changed(true)
	if len(h.open) != 2 || !h.open[0] || h.open[1] {
		t.Fatalf("heard %v", h.open)
	}
}
