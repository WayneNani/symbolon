package vaultapp

import (
	"context"
	"errors"
	"strconv"
	stdsync "sync"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
)

// A vault whose item changes do not validate (04 HD-12, OI-308). The new key after the removal of a device names the last
// change of every vault. If the changes that the server serves are damaged, the core asks within the operation, after it
// took the right to write from whoever loses access, and signs exactly the end that it asked about. The app only shows
// the question; no binding takes an end or an answer in advance.

const (
	// alertBrokenChain: the changes of the vault do not validate, so this device does not use it. Detail is the reason
	// (brokenReason). With the decision "complete" the vault still owes a new key, and the user can start that step.
	alertBrokenChain = "broken-chain"
	decisionComplete = "complete"
)

// Reasons why the changes of a vault do not validate.
const (
	brokenMalformed = "malformed" // something that is no change
	brokenInvalid   = "invalid"   // a change that does not fit: signature, permission or order
)

func brokenReason(err error) string {
	if errors.Is(err, sync.ErrMalformed) && !errors.Is(err, items.ErrIntegrity) {
		return brokenMalformed
	}
	return brokenInvalid
}

// BrokenChain is the open question of getBrokenChain: may an entry of this account name the end of a chain that does not
// validate? Change and Hash are that end as the server states it.
type BrokenChain struct {
	ID     string `json:"id"`
	Vault  string `json:"vault"`
	Change uint64 `json:"change"`
	Hash   string `json:"hash"`
	Reason string `json:"reason"`
}

// brokenGate holds the open question. The operation that asks waits under App.mu, so the question has a mutex of its own:
// the UI reads and answers it without App.mu.
type brokenGate struct {
	mu     stdsync.Mutex
	seq    uint64
	open   *BrokenChain
	answer chan bool
}

// put opens a question and returns the channel of its answer.
func (g *brokenGate) put(q BrokenChain) <-chan bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seq++
	q.ID = strconv.FormatUint(g.seq, 10)
	g.open, g.answer = &q, make(chan bool, 1)
	return g.answer
}

func (g *brokenGate) clear() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open, g.answer = nil, nil
}

func (g *brokenGate) get() *BrokenChain {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open
}

// give answers question id, which is closed then: a second answer finds none.
func (g *brokenGate) give(id string, confirmed bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open == nil {
		return CodeNotFound
	}
	if g.open.ID != id {
		return CodeNotFound
	}
	g.answer <- confirmed
	g.open, g.answer = nil, nil
	return nil
}

// askBroken waits for the user's answer. The end of ctx, which a lock cancels, is a no.
func (a *App) askBroken(ctx context.Context, vault string, b *sync.BrokenHeadsError) bool {
	end, _ := b.End.Head() // nothing else is offered for a confirmation
	answer := a.broken.put(BrokenChain{Vault: vault, Change: end.Seq, Hash: end.Hash.String(), Reason: brokenReason(b.Err)})
	a.cfg.OnBrokenChain(true)
	defer a.cfg.OnBrokenChain(false)
	defer a.broken.clear()
	select {
	case confirmed := <-answer:
		return confirmed
	case <-ctx.Done():
		return false
	}
}

// confirmBroken is sync.Config.ConfirmBroken. A step that the user did not start (every sync) is never asked.
func (s *session) confirmBroken(b *sync.BrokenHeadsError) bool {
	if s.ask == nil {
		return false
	}
	return s.ask(b)
}

// asking runs a removal or key change that the user started; it may ask about a damaged chain. The names are read before,
// because the engine must not be used during the question.
func (s *session) asking(ctx context.Context, fn func() error) error {
	names := map[logs.ID]string{}
	for _, v := range s.anchorVaults() {
		names[v.ID] = text.Display(v.Name)
	}
	s.ask = func(b *sync.BrokenHeadsError) bool {
		name, known := names[b.Vault]
		if !known {
			name = shortID(b.Vault)
		}
		return s.app.askBroken(ctx, name, b)
	}
	defer func() { s.ask = nil }()
	return fn()
}

func brokenID(vault logs.ID) string { return "broken:" + vault.String() }

// brokenAlert explains a damaged vault; owed says that this device can still change its key.
func (s *session) brokenAlert(f settleFailure, owed bool) SecurityAlert {
	a := SecurityAlert{ID: brokenID(f.vault), Kind: alertBrokenChain, Severity: severityAlarm, Vault: s.anchorName(f.vault),
		Detail: brokenReason(f.err)}
	if owed {
		a.Decision = ptr(decisionComplete)
	}
	return a
}

// completeKeyChange changes the key that a damaged vault still owes, with the question about its chain.
func (s *session) completeKeyChange(ctx context.Context, alertID string) error {
	for _, f := range s.alerts.settle {
		if brokenID(f.vault) != alertID {
			continue
		}
		if err := s.asking(ctx, func() error {
			_, err := s.layer().FinishRotation(ctx, f.vault)
			return err
		}); err != nil {
			return err
		}
		_, err := s.refresh(ctx)
		return err
	}
	return CodeNotFound // resolveAlert found it in the list
}

// GetBrokenChain returns the open question about a damaged chain, null if there is none. The operation that asks is still
// running, so this neither waits for it nor counts as user activity: the idle lock ends a question nobody answers.
func (b *Bindings) GetBrokenChain() (*BrokenChain, error) {
	if err := b.ready(); err != nil {
		return nil, err
	}
	return b.app.broken.get(), nil
}

// AnswerBrokenChain answers the open question id. CodeNotFound: it is closed already, for example by a lock.
func (b *Bindings) AnswerBrokenChain(id string, confirmed bool) error {
	return do(b, func(context.Context) error { return b.app.broken.give(id, confirmed) })
}
