package vaultapp

import (
	"context"
	"encoding/hex"
	"maps"
	"slices"
	"strconv"
	stdsync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/browserext"
)

// The passkey requests of pages that reach the app through the browser extension (spec/14 BX-43…BX-48). The extension asks on a
// connection of its own for each request whether the app takes it (passkey-begin) and then waits for the user
// (passkey-finish). The user answers in the app's window only: the UI shows the prompt and answers it through the bindings
// below. A closed connection is the page's abort.

const (
	// passkeyPromptTime bounds how long a page waits for the user; the extension closes the connection earlier if the page does.
	passkeyPromptTime = 2 * time.Minute
	// passkeyFollowTime bounds the wait for the request after an unlock that a browser asked for.
	passkeyFollowTime = 10 * time.Second
)

// passkeyWindow bounds the prompts of one origin, wakeWindow the questions for an unlock, however they end.
var (
	passkeyWindow = browserext.Window{N: 3, D: time.Minute}
	wakeWindow    = browserext.Window{N: 5, D: time.Minute}
)

// Kinds of a PasskeyPrompt.
const (
	passkeyUnlock  = "unlock"
	passkeyLoading = "loading"
	passkeySignIn  = "sign-in"
	passkeyCreate  = "create"
	passkeyOrphan  = "orphan"
)

// PasskeyPrompt is what the app shows for a page's passkey request (getPasskeyPrompt).
type PasskeyPrompt struct {
	ID string `json:"id"`
	// Kind is "unlock" (the app is locked; no site is named, because nothing is checked yet, BX-47), "loading" (unlocked for a
	// browser, whose request comes next), "sign-in", "create" or "orphan": what is left of a request that has ended (PA-9): the
	// passkey in ItemID was saved without the page, with MaybeSaved it may have been, else the page just gave up.
	Kind string `json:"kind"`
	// Browser is "chromium" or "firefox".
	Browser string `json:"browser"`
	RPID    string `json:"rpId"`
	ItemID  string `json:"itemId"`
	// SignIn is set for "sign-in", Creation for "create", else null.
	SignIn   *PasskeyOffer         `json:"signIn"`
	Creation *PasskeyCreationOffer `json:"creation"`
	// MaybeSaved: the last attempt to save failed, but the passkey may have arrived.
	MaybeSaved bool `json:"maybeSaved"`
	// Verified: an attempt to save verified the user, and another one takes no PIN.
	Verified bool `json:"verified"`
	// KeyTries is how many more PINs a security key takes, after the error "pin-invalid".
	KeyTries int `json:"keyTries"`
}

// PromptEvent is a change of the passkey prompt for the host's window.
type PromptEvent int

// Prompt events. PromptOpened brings the window to the front. PromptAnswered gives the focus back to the browser: the user
// decided here. PromptEnded is an end without the user, who may be typing a PIN: the window stays, so that nothing of it lands
// in the page (BX-46).
const (
	PromptOpened PromptEvent = iota
	PromptChanged
	PromptEnded
	PromptAnswered
)

// passkeyPrompt is a PasskeyPrompt with the state of its request; passkeyPrompts.mu guards it.
type passkeyPrompt struct {
	PasskeyPrompt

	pairing  string // hex id
	request  PasskeyRequest
	creation *PasskeyCreation
	ctx      context.Context // of SignIn and Save
	cancel   context.CancelFunc
	timer    Timer
	opened   chan struct{}      // closed when the app unlocks, for passkeyUnlock
	answer   chan passkeyResult // capacity 1, for the connection
	running  bool               // SignIn or Save runs
}

// passkeyResult is the answer of passkey-finish.
type passkeyResult struct{ result, response string }

// passkeyPrompts holds the one request that waits for the user, and what is left of earlier ones, which the UI shows when no
// request is open. Its mutex is taken after App.mu or without it, never before: the UI sees a prompt also while an operation
// holds App.mu.
type passkeyPrompts struct {
	clock   Clock
	mu      stdsync.Mutex
	tell    func(PromptEvent)
	seq     uint64
	open    *passkeyPrompt
	orphans []PasskeyPrompt
	asked   map[string]*browserext.Limiter // by origin
	wakes   *browserext.Limiter            // questions for an unlock
	refused *browserext.Limiter            // those that the user did not want
}

func newPasskeyPrompts(c Clock) *passkeyPrompts {
	return &passkeyPrompts{clock: c, tell: func(PromptEvent) {}, asked: map[string]*browserext.Limiter{},
		wakes: browserext.NewLimiter(wakeWindow), refused: browserext.NewLimiter(browserext.DenialWindows...)}
}

func newPasskeyPrompt(kind, browser string) *passkeyPrompt {
	ctx, cancel := context.WithCancel(context.Background())
	return &passkeyPrompt{PasskeyPrompt: PasskeyPrompt{Kind: kind, Browser: browser}, ctx: ctx, cancel: cancel,
		opened: make(chan struct{}), answer: make(chan passkeyResult, 1)}
}

// replace shows p instead of old, which may be nil for none, and reports whether old was what is open.
func (h *passkeyPrompts) replace(old, p *passkeyPrompt) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.replaceLocked(old, p)
}

func (h *passkeyPrompts) replaceLocked(old, p *passkeyPrompt) bool {
	if h.open != old {
		return false
	}
	h.forgetLocked()
	if old != nil {
		old.timer.Stop()
	}
	p.ID, h.open = h.nextID(), p
	p.timer = h.clock.AfterFunc(passkeyPromptTime, func() { h.end(p) })
	h.tell(PromptOpened)
	return true
}

// wake shows p, the question for an unlock, and returns an error code if it may not (BX-47).
func (h *passkeyPrompts) wake(p *passkeyPrompt) (code string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock.Now()
	if h.refused.Full(now) || h.wakes.Full(now) {
		return browserext.CodeRate
	}
	if !h.replaceLocked(nil, p) {
		return browserext.CodeBusy
	}
	h.wakes.Add(now)
	return ""
}

func (h *passkeyPrompts) nextID() string {
	h.seq++
	return strconv.FormatUint(h.seq, 10)
}

// closeLocked ends the open request and gives its page the answer. Saving goes on, and its end decides what there is to say
// (saved).
func (h *passkeyPrompts) closeLocked(r passkeyResult, e PromptEvent) {
	p := h.open
	p.timer.Stop()
	p.answer <- r // the only send on a channel of capacity 1
	if p.creation == nil || !p.creation.storing.Load() {
		p.cancel()
	}
	h.open = nil
	h.tell(e)
}

// end is the end of the request p without the user: the page aborted, its time is over, or the app locks. The user hears of it,
// except where the question was only for an unlock. Without p nothing happens, nor after an answer.
func (h *passkeyPrompts) end(p *passkeyPrompt) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p == nil || h.open != p {
		return
	}
	if p.Kind != passkeyUnlock {
		h.orphanLocked(p, "")
	}
	h.closeLocked(passkeyResult{result: browserext.PasskeyCancelled}, PromptEnded)
}

// drop closes p, what a wake left open: the app does not take the request, and the browser goes on.
func (h *passkeyPrompts) drop(p *passkeyPrompt) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.open == p {
		h.closeLocked(passkeyResult{}, PromptEnded)
	}
}

// forgetLocked drops the notice that a page gave up once there is something else to see. What may be in a vault stays.
func (h *passkeyPrompts) forgetLocked() {
	h.orphans = slices.DeleteFunc(h.orphans, func(o PasskeyPrompt) bool { return o.ItemID == "" && !o.MaybeSaved })
}

// orphanLocked keeps what the user has to know about the ended request p.
func (h *passkeyPrompts) orphanLocked(p *passkeyPrompt, item string) {
	h.forgetLocked()
	h.orphans = append(h.orphans, PasskeyPrompt{ID: h.nextID(), Kind: passkeyOrphan, Browser: p.Browser, RPID: p.RPID, ItemID: item,
		MaybeSaved: p.MaybeSaved})
}

// unlocked turns the question for an unlock into the notice that the app loads (tellLock).
func (h *passkeyPrompts) unlocked() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.forgetLocked()
	if h.open != nil && h.open.Kind == passkeyUnlock {
		h.open.Kind = passkeyLoading
		close(h.open.opened)
		h.tell(PromptChanged)
	}
}

// admit reports whether a request of origin may open a prompt on a connection that shows held (nil: nothing), and counts it
// (BX-46).
func (h *passkeyPrompts) admit(held *passkeyPrompt, origin string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock.Now()
	maps.DeleteFunc(h.asked, func(_ string, l *browserext.Limiter) bool { return l.Idle(now) })
	l, ok := h.asked[origin]
	if !ok {
		l = browserext.NewLimiter(passkeyWindow)
		h.asked[origin] = l
	}
	return h.open == held && l.Allow(now)
}

// current returns what the UI shows: of a locked app only the question for the unlock.
func (h *passkeyPrompts) current(locked bool) *PasskeyPrompt {
	h.mu.Lock()
	defer h.mu.Unlock()
	var p *PasskeyPrompt
	switch {
	case h.open != nil:
		p = &h.open.PasskeyPrompt
	case len(h.orphans) > 0:
		p = &h.orphans[0]
	}
	if p == nil || locked != (p.Kind == passkeyUnlock) {
		return nil
	}
	return ptr(*p)
}

// run takes the prompt id for an answer of the user with a passkey.
func (h *passkeyPrompts) run(id, kind string) (*passkeyPrompt, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.open
	if p == nil || p.ID != id {
		return nil, CodeNotFound
	}
	if p.Kind != kind || p.running {
		return nil, CodeInvalid
	}
	p.running, p.MaybeSaved = true, false
	return p, nil
}

// dismiss is an answer of the user without a passkey: one of the results of passkey-finish besides PasskeyDone. That of an
// orphan goes to nobody.
func (h *passkeyPrompts) dismiss(id, result string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.open == nil && len(h.orphans) > 0 && h.orphans[0].ID == id {
		h.orphans = h.orphans[1:]
		h.tell(PromptChanged)
		return nil
	}
	p := h.open
	if p == nil || p.ID != id {
		return CodeNotFound
	}
	switch result {
	case browserext.PasskeyElsewhere, browserext.PasskeyCancelled:
	case browserext.PasskeyExists:
		if p.Creation == nil || !p.Creation.Excluded {
			return CodeInvalid
		}
	default:
		return CodeInvalid
	}
	h.closeLocked(passkeyResult{result: result}, PromptAnswered)
	return nil
}

// signedIn ends SignIn: its response goes to the page if that still waits.
func (h *passkeyPrompts) signedIn(p *passkeyPrompt, response string, err error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	p.running = false
	if err != nil {
		return err
	}
	if h.open != p {
		return CodeCancelled
	}
	h.closeLocked(passkeyResult{result: browserext.PasskeyDone, response: response}, PromptAnswered)
	return nil
}

// saved ends Save. A passkey that the page does not get, or may not have got, is no silent success (PA-9): the user hears of
// it and can remove it.
func (h *passkeyPrompts) saved(p *passkeyPrompt, r SavedPasskey, unclear, verified bool, err error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	p.running, p.MaybeSaved, p.Verified = false, err != nil && unclear, verified
	switch {
	case h.open == p && err == nil:
		h.closeLocked(passkeyResult{result: browserext.PasskeyDone, response: r.Response}, PromptAnswered)
	case h.open == p:
		h.tell(PromptChanged)
	case err == nil || p.MaybeSaved:
		h.orphanLocked(p, r.ItemID)
		h.tell(PromptChanged)
	}
	return err
}

// ceremony is the passkey request of one connection.
type ceremony struct {
	a       *App
	bc      bconn
	browser string
	held    *passkeyPrompt // what the connection shows since its wake, or nil
	late    Timer          // ends a connection that asks for nothing after its wake
	begun   *passkeyPrompt // accepted by begin, shown by finish
}

// close ends what the connection still shows.
func (c *ceremony) close() {
	if c.held != nil {
		c.late.Stop()
	}
	c.a.passkeys.end(c.held)
}

// wake shows that a browser asks for an unlock and waits for it and for the items (BX-47). It answers awake, after which the
// connection goes on with a hello, and reports whether it does. What answered the unlock verifies nobody for the request
// that follows (PA-5).
func (c *ceremony) wake(ctx context.Context) bool {
	if code := c.unlock(ctx); code != "" {
		_ = c.bc.write(browserext.ErrorMessage(code))
		return false
	}
	c.late = c.a.cfg.Clock.AfterFunc(passkeyFollowTime, func() { _ = c.bc.c.Close() })
	_ = c.bc.write(browserext.Outer{T: browserext.TAwake}) // a broken connection shows in the next read
	return true
}

func (c *ceremony) unlock(ctx context.Context) (code string) {
	a, h := c.a, c.a.passkeys
	a.mu.Lock()
	_, err := a.loadRecord()
	a.mu.Unlock()
	if err != nil {
		return browserext.CodeUnpaired // without a device there is nothing to unlock
	}
	p := newPasskeyPrompt(passkeyUnlock, c.browser)
	if code := h.wake(p); code != "" {
		return code
	}
	if a.isOpen() { // since the hello that was answered with locked
		h.unlocked()
	}
	left, stop := c.bc.watch()
	defer stop()
	ready := make(chan error, 1)
	go func() {
		select {
		case <-p.opened:
			_, err := with(a, func(*session) (struct{}, error) { return struct{}{}, nil }) // after the first sync
			ready <- err
		case <-p.ctx.Done():
		}
	}()
	select {
	case err := <-ready:
		if err == nil {
			c.held = p
			return ""
		}
	case <-left:
	case <-ctx.Done():
	case <-p.answer:
		h.mu.Lock()
		h.refused.Add(h.clock.Now())
		h.mu.Unlock()
	}
	h.end(p)
	return browserext.CodeDenied
}

// begin answers whether the app takes the request (BX-44). It shows nothing; what a wake left open closes if the app does not,
// and the browser goes on.
func (c *ceremony) begin(pid string, r browserext.Request) []byte {
	a := c.a
	c.begun = nil
	if c.held != nil {
		c.late.Stop()
		defer func() {
			if c.begun == nil {
				a.passkeys.drop(c.held)
			}
		}()
	}
	verifies, err := with(a, func(s *session) (bool, error) { return s.rec.verifier() != "", nil })
	if err != nil {
		return browserext.ErrorAnswer(browserext.AnswerLocked)
	}
	p, err := c.offer(r)
	if err != nil {
		return browserext.ErrorAnswer(answerCode(err))
	}
	if p == nil {
		return browserext.PasskeyBeginAnswer(false, verifies)
	}
	p.pairing = pid
	ok := a.passkeys.admit(c.held, r.Origin)
	if ok && p.Kind == passkeySignIn { // it counts like a login (BX-17), but only once the user confirmed (releasePasskey)
		a.mu.Lock()
		ok = !a.browser.limitsOf(pid).secrets.Full(a.cfg.Clock.Now())
		a.mu.Unlock()
	}
	if ok {
		c.begun = p
	}
	return browserext.PasskeyBeginAnswer(ok, verifies)
}

// offer returns the question for a request, or nil if the app has nothing to do with it.
func (c *ceremony) offer(r browserext.Request) (*passkeyPrompt, error) {
	pk, req := NewPasskeys(c.a), PasskeyRequest{Options: []byte(r.Options), Origin: r.Origin}
	if r.Kind == browserext.PasskeyGet {
		o, err := pk.Find(req)
		if o == nil {
			return nil, err
		}
		p := newPasskeyPrompt(passkeySignIn, c.browser)
		p.RPID, p.SignIn, p.request = o.RPID, o, req
		return p, nil
	}
	n, err := pk.Begin(req)
	if n == nil {
		return nil, err
	}
	p := newPasskeyPrompt(passkeyCreate, c.browser)
	p.RPID, p.Creation, p.creation = n.Offer.RPID, &n.Offer, n
	return p, nil
}

// finish shows the question and waits for its answer (BX-46); nil means that the page is gone.
func (c *ceremony) finish(ctx context.Context) []byte {
	p := c.begun
	c.begun = nil
	if p == nil {
		return nil // no request: nothing of this protocol
	}
	h := c.a.passkeys
	if !h.replace(c.held, p) {
		return browserext.PasskeyAnswer(browserext.PasskeyElsewhere, "") // another one came first
	}
	left, stop := c.bc.watch()
	defer stop()
	select {
	case r := <-p.answer:
		return browserext.PasskeyAnswer(r.result, r.response)
	case <-left:
	case <-ctx.Done():
	}
	h.end(p)
	return nil
}

// confirmPasskey is ConfirmPasskey: it signs in and logs the release before the page gets it (BX-42). A pairing that was
// removed meanwhile gets nothing.
func (a *App) confirmPasskey(id, item, credential, pin string) error {
	p, err := a.passkeys.run(id, passkeySignIn)
	if err != nil {
		return err
	}
	response, err := NewPasskeys(a).SignIn(p.ctx, p.request, item, credential, pin)
	if err == nil {
		_, err = with(a, func(s *session) (struct{}, error) { return struct{}{}, s.releasePasskey(p, item) })
	}
	return a.passkeys.signedIn(p, response, err)
}

func (s *session) releasePasskey(p *passkeyPrompt, item string) error {
	e, err := s.releasableItem(item)
	if err != nil {
		return err
	}
	list, err := s.pairings()
	if err != nil {
		return CodeIntegrity
	}
	if !slices.ContainsFunc(list.Pairings, func(r browserRecord) bool { return hex.EncodeToString(r.ID) == p.pairing }) {
		return CodeNotFound
	}
	now := s.app.cfg.Clock.Now()
	if err := s.logRelease(p.pairing, e, p.request.Origin, "passkey", now); err != nil {
		return CodeUnknown // a file of this device: no service is unavailable
	}
	s.app.browser.limitsOf(p.pairing).secrets.Add(now)
	return nil
}

// savePasskey is SavePasskey.
func (a *App) savePasskey(id, target, pin string) error {
	p, err := a.passkeys.run(id, passkeyCreate)
	if err != nil {
		return err
	}
	r, err := p.creation.Save(p.ctx, target, pin)
	unclear, verified := p.creation.afterSave()
	return a.passkeys.saved(p, r, unclear, verified, err)
}

// GetPasskeyPrompt returns what the app shows for a passkey request of a browser, null if there is none (spec/14 BX-46,
// BX-47). It answers also while the app is locked or loads, and like GetSshConfirmation it does not count as user activity.
func (b *Bindings) GetPasskeyPrompt() (*PasskeyPrompt, error) {
	if err := b.ready(); err != nil {
		return nil, err
	}
	p := b.app.passkeys.current(!b.app.isOpen())
	if p != nil {
		p.KeyTries = int(b.app.keyTries.Load())
	}
	return p, nil
}

// ConfirmPasskey signs in at the page of the prompt with a passkey of its choices. pin is that of PasskeySite.verify. After an
// error the prompt stays open.
func (b *Bindings) ConfirmPasskey(id, itemID, credentialID, pin string) error {
	return do(b, func(context.Context) error { return b.app.confirmPasskey(id, itemID, credentialID, pin) })
}

// SavePasskey makes the passkey of the prompt in target, an item or vault of its offer. After an error the prompt stays open,
// and a second call first looks whether the passkey arrived after all.
func (b *Bindings) SavePasskey(id, target, pin string) error {
	return do(b, func(context.Context) error { return b.app.savePasskey(id, target, pin) })
}

// DismissPasskey closes the prompt: result is "elsewhere" (the browser asks for another key or device), "cancelled" or "exists"
// (the page learns that there is a passkey already).
func (b *Bindings) DismissPasskey(id, result string) error {
	return do(b, func(context.Context) error { return b.app.passkeys.dismiss(id, result) })
}
