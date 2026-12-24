package mobile

import (
	"testing"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

type heard struct{ open []bool }

func (h *heard) QuestionChanged(open bool) { h.open = append(h.open, open) }

// TestBrokenChain (04 HD-12): the question crosses the bridge, its listener may be missing, and an answer without a
// question is refused.
func TestBrokenChain(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	q, err := p.app.BrokenChain()
	must(t, err)
	if q != nil {
		t.Fatalf("question %+v", q)
	}
	wantCode(t, p.app.AnswerBrokenChain("1", true), vaultapp.CodeNotFound)
	got := brokenChain(&vaultapp.BrokenChain{ID: "1", Vault: "Ops", Change: 7, Hash: "ab", Reason: "invalid"})
	if *got != (BrokenChain{ID: "1", Vault: "Ops", Change: 7, Hash: "ab", Reason: "invalid"}) {
		t.Fatalf("question %+v", got)
	}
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
