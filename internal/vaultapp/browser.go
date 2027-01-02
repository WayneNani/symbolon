package vaultapp

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/WayneNani/symbolon/core/autofill"
	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/webauthn"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/nmhost"
)

// The browser extension's channel (spec/14, AP 2.4). The app serves a socket next to the SSH agent's; the
// extension reaches it through the native-messaging host. Pairings are device-local (07 CS-14) and readable only
// while unlocked; the pairing dialog is the app's own (ui/), driven by the attention callback and the bindings.
// Everything a connection learns about items goes through the AF rules of core/autofill (04 §1.2).

// Limits of the channel (BX-5, BX-11, BX-13).
const (
	filePairings      = "browser-pairings"
	maxBrowserConns   = 16
	maxPairings       = 32
	browserIdle       = 10 * time.Minute
	browserFrame      = 10 * time.Second
	pairingDialogTime = 2 * time.Minute
	pairingRevealTime = 10 * time.Second
	pairingTries      = 3
)

// browserHost is the extension channel of an App. It is guarded by App.mu.
type browserHost struct {
	attention func(bool)
	// untracked is called after a connection left the count (tests wait on it; nil in the app).
	untracked func()
	ln        *agentsock.Listener
	cancel    context.CancelFunc
	done      chan struct{}
	conns     map[net.Conn]string // connection → hex id of its pairing ("" before a session)
	dialog    *pairDialog
	seq       uint64
	denials   *browserext.Limiter
	limits    map[string]*pairLimits
}

// pairLimits are the rate limits of one pairing (BX-17).
type pairLimits struct{ secrets, candidates, writes *browserext.Limiter }

// pairDialog is the open pairing dialog (BX-11). pend is nil until the extension revealed its key.
type pairDialog struct {
	id       string
	caller   string
	browser  string
	program  string
	pend     *browserext.Pending
	tries    int
	deadline time.Time
	timer    Timer
	answer   chan bool
	decided  atomic.Bool // the answer is given (the timer gives it without App.mu)
	pairID   []byte
}

// deny refuses the pairing unless the dialog has an answer already.
func (d *pairDialog) deny() {
	if d.decided.CompareAndSwap(false, true) {
		d.answer <- false // the only send on a channel of capacity 1
	}
}

// ServeBrowser opens the socket of the extension channel at path (agentsock.BrowserPath) and serves it until
// Shutdown. attention is called with true when a pairing dialog opens and with false when it closes, passkeys for every change
// of the passkey prompt; they must not call back into the App synchronously.
func (a *App) ServeBrowser(path string, attention func(bool), passkeys func(PromptEvent)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.browser != nil {
		return nil
	}
	l, err := agentsock.ListenBrowser(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &browserHost{attention: attention, ln: l, cancel: cancel, done: make(chan struct{}),
		conns: map[net.Conn]string{}, denials: browserext.NewLimiter(browserext.DenialWindows...),
		limits: map[string]*pairLimits{}}
	a.browser = h
	a.passkeys.mu.Lock()
	a.passkeys.tell = passkeys
	a.passkeys.mu.Unlock()
	go func() {
		defer close(h.done)
		agentsock.Serve(ctx, l, func(ctx context.Context, c *net.UnixConn, _ sshagent.Peer) { a.serveBrowserConn(ctx, c) })
	}()
	return nil
}

// stopBrowser closes the socket and ends every connection (Shutdown).
func (a *App) stopBrowser() {
	a.mu.Lock()
	h := a.browser
	if h == nil {
		a.mu.Unlock()
		return
	}
	_ = h.ln.Close()
	h.cancel()
	a.mu.Unlock()
	<-h.done
}

// browserLockLocked ends every connection and denies an open dialog (BX-16). a.mu is held.
func (a *App) browserLockLocked() {
	h := a.browser
	if h == nil {
		return
	}
	if h.dialog != nil {
		h.dialog.deny()
	}
	for c := range h.conns {
		_ = c.Close()
	}
}

// bconn is one connection with the framing of BX-4.
type bconn struct{ c net.Conn }

// read reads one frame: the next one may take browserIdle to start, the rest of it browserFrame.
func (b bconn) read() ([]byte, error) {
	_ = b.c.SetReadDeadline(time.Now().Add(browserIdle))
	var h [4]byte
	if _, err := io.ReadFull(b.c, h[:]); err != nil {
		return nil, err
	}
	_ = b.c.SetReadDeadline(time.Now().Add(browserFrame))
	return nmhost.ReadFrame(io.MultiReader(strings.NewReader(string(h[:])), b.c), binary.BigEndian)
}

// write writes one message within browserFrame.
func (b bconn) write(m browserext.Outer) error {
	_ = b.c.SetWriteDeadline(time.Now().Add(browserFrame))
	return nmhost.WriteFrame(b.c, binary.BigEndian, m.Marshal())
}

// serveBrowserConn runs one connection: attach, then pairings and at most one session (§5).
func (a *App) serveBrowserConn(ctx context.Context, c net.Conn) {
	if !a.browserTrack(c) {
		return
	}
	defer a.browserUntrack(c)
	bc := bconn{c: c}
	b, err := bc.read()
	if err != nil {
		return
	}
	attach, err := browserext.ParseAttach(b)
	if err != nil {
		return
	}
	browser, _ := browserext.BrowserOf(attach.Caller) // checked by ParseAttach
	pk := &ceremony{a: a, bc: bc, browser: browser}
	defer pk.close()
	for {
		b, err := bc.read()
		if err != nil {
			return
		}
		m, err := browserext.ParseFromExtension(b)
		if err != nil {
			return
		}
		switch m.T {
		case browserext.TPairCommit:
			if !a.browserPair(ctx, bc, attach, m) {
				return
			}
		case browserext.THello:
			a.browserSession(ctx, bc, attach, m, pk)
			return
		case browserext.TWake:
			if pk.held != nil || !pk.wake(ctx) {
				return
			}
		default:
			return
		}
	}
}

// browserTrack registers a connection unless the limit is reached (BX-5).
func (a *App) browserTrack(c net.Conn) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.browser // set before Serve starts
	if len(h.conns) >= maxBrowserConns {
		return false
	}
	h.conns[c] = ""
	return true
}

func (a *App) browserUntrack(c net.Conn) {
	a.mu.Lock()
	delete(a.browser.conns, c)
	hook := a.browser.untracked
	a.mu.Unlock()
	if hook != nil {
		hook()
	}
}

// browserPair runs one pairing on the connection (BX-10…BX-12) and reports whether the connection continues.
func (a *App) browserPair(ctx context.Context, bc bconn, attach, commit browserext.Outer) bool {
	d, code := a.openDialog(attach)
	if code != "" {
		_ = bc.write(browserext.ErrorMessage(code))
		return false
	}
	p, keys := browserext.StartPairing(attach.Caller, commit)
	// The reserved slot waits pairingRevealTime for the reveal, not browserIdle: a commitment that is not opened in
	// time (no reveal, another message, a closed connection) is a denial, so a local process cannot keep the
	// pairing busy (BX-11).
	late := a.cfg.Clock.AfterFunc(pairingRevealTime, func() { _ = bc.c.Close() })
	_ = bc.write(keys) // a broken connection shows in the read
	b, err := bc.read()
	late.Stop()
	if err != nil {
		a.closeDialog(d, true)
		return false
	}
	reveal, err := browserext.ParseFromExtension(b)
	if err != nil {
		a.closeDialog(d, true)
		return false
	}
	pend, err := p.Reveal(reveal)
	if err != nil {
		a.closeDialog(d, true)
		_ = bc.write(browserext.ErrorMessage(browserext.CodeDenied))
		return false
	}
	a.showDialog(d, pend)
	ok := a.awaitDialog(ctx, bc, d)
	a.closeDialog(d, !ok)
	if !ok {
		_ = bc.write(browserext.ErrorMessage(browserext.CodeDenied))
		return false
	}
	done, _ := pend.Done(d.pairID) // a 16-byte id
	_ = bc.write(done)             // a broken connection shows in the next read
	return true
}

// awaitDialog waits for the user's answer. An extension that goes away (closes its port) or sends anything while the
// dialog is open denies it at once: it neither keeps the dialog on screen nor holds a connection slot until the
// dialog times out (BX-5, BX-11).
func (a *App) awaitDialog(ctx context.Context, bc bconn, d *pairDialog) bool {
	left, stop := bc.watch()
	defer stop()
	select {
	case ok := <-d.answer:
		return ok
	case <-ctx.Done():
	case <-left:
	}
	return false
}

// watch reports through left that the extension went away or sent something while it has to wait; the prompt's own timer ends
// the wait. stop ends the watch, before the next message is read.
func (b bconn) watch() (left <-chan struct{}, stop func()) {
	_ = b.c.SetReadDeadline(time.Time{})
	gone := make(chan struct{})
	go func() {
		var one [1]byte
		_, _ = b.c.Read(one[:]) // returns on data, a closed port or the deadline that stop sets
		close(gone)
	}()
	return gone, func() {
		_ = b.c.SetReadDeadline(time.Now())
		<-gone
	}
}

// openDialog reserves the pairing dialog (BX-11): only while unlocked, one at a time, not after three denials.
func (a *App) openDialog(attach browserext.Outer) (*pairDialog, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.browser
	if a.s == nil {
		return nil, browserext.CodeLocked
	}
	if h.dialog != nil {
		return nil, browserext.CodeBusy
	}
	if h.denials.Full(a.cfg.Clock.Now()) {
		return nil, browserext.CodeRate
	}
	browser, _ := browserext.BrowserOf(attach.Caller) // checked by ParseAttach
	h.seq++
	d := &pairDialog{id: strconv.FormatUint(h.seq, 10), caller: attach.Caller, browser: browser,
		program: attach.Browser, tries: pairingTries, answer: make(chan bool, 1)}
	h.dialog = d
	return d, ""
}

// showDialog arms the reserved dialog with the transcript and tells the UI. A lock since the reservation has
// answered it already (browserLockLocked), so the wait that follows ends at once.
func (a *App) showDialog(d *pairDialog, pend *browserext.Pending) {
	a.mu.Lock()
	d.pend = pend
	d.deadline = a.cfg.Clock.Now().Add(pairingDialogTime)
	d.timer = a.cfg.Clock.AfterFunc(pairingDialogTime, func() { d.deny() })
	attention := a.browser.attention
	a.mu.Unlock()
	attention(true)
}

// closeDialog ends a dialog; a denial counts against the limit of BX-11.
func (a *App) closeDialog(d *pairDialog, denied bool) {
	a.mu.Lock()
	h := a.browser
	shown := d.pend != nil
	h.dialog = nil // d: one dialog at a time
	if d.timer != nil {
		d.timer.Stop()
	}
	if denied {
		h.denials.Add(a.cfg.Clock.Now())
	}
	attention := h.attention
	a.mu.Unlock()
	if shown {
		attention(false)
	}
}

// BrowserPairingRequest is the open pairing dialog: the extension that asks, without any code (BX-11).
type BrowserPairingRequest struct {
	ID string `json:"id"`
	// Browser is "chromium" or "firefox".
	Browser string `json:"browser"`
	// Caller is the extension origin or add-on id the host reported.
	Caller string `json:"caller"`
	// Program is the browser's executable as the host saw it (display only, may be empty).
	Program   string `json:"program"`
	TriesLeft int    `json:"triesLeft"`
	// ExpiresAt is the ISO 8601 time at which the dialog counts as denied.
	ExpiresAt string `json:"expiresAt"`
}

// BrowserPairingAnswer is the result of a typed code: paired with the code to type into the extension, or not
// (with the tries left; 0 means the pairing was denied).
type BrowserPairingAnswer struct {
	Paired    bool   `json:"paired"`
	Code      string `json:"code"`
	TriesLeft int    `json:"triesLeft"`
}

// BrowserExtension is a paired extension (BX-13).
type BrowserExtension struct {
	ID      string `json:"id"`
	Browser string `json:"browser"`
	Caller  string `json:"caller"`
	Created string `json:"created"`
}

// browserPairing is getBrowserPairing.
func (a *App) browserPairing() *BrowserPairingRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.browser
	if h == nil {
		return nil
	}
	d := h.dialog
	if d == nil {
		return nil
	}
	if d.pend == nil {
		return nil
	}
	return &BrowserPairingRequest{ID: d.id, Browser: d.browser, Caller: d.caller, Program: d.program,
		TriesLeft: d.tries, ExpiresAt: iso(d.deadline)}
}

// answerPairing checks the code the user typed (BX-11); on a match it stores the pairing and returns code_a.
func (a *App) answerPairing(s *session, id, code string) (BrowserPairingAnswer, error) {
	h := a.browser
	if h == nil {
		return BrowserPairingAnswer{}, CodeNotFound
	}
	d := h.dialog
	if d == nil {
		return BrowserPairingAnswer{}, CodeNotFound
	}
	if d.id != id {
		return BrowserPairingAnswer{}, CodeNotFound
	}
	if d.pend == nil {
		return BrowserPairingAnswer{}, CodeNotFound
	}
	if d.tries <= 0 {
		return BrowserPairingAnswer{}, nil // denied after three wrong codes; the dialog is about to close
	}
	if !d.pend.Check(strings.Join(strings.Fields(code), "")) {
		d.tries--
		if d.tries == 0 {
			d.deny()
		}
		return BrowserPairingAnswer{TriesLeft: d.tries}, nil
	}
	if !d.decided.CompareAndSwap(false, true) {
		return BrowserPairingAnswer{}, nil // denied meanwhile (timeout, the extension left, a lock)
	}
	pid := browserext.NewID()
	err := s.editPairings(func(p *browserPairings) error {
		if len(p.Pairings) >= maxPairings {
			return CodeInvalid
		}
		browser, _ := browserext.BrowserOf(d.caller)
		p.Pairings = append(p.Pairings, browserRecord{ID: pid, Caller: d.caller, Browser: browser,
			Key: slices.Clone(d.pend.Key()), Created: a.now()})
		return nil
	})
	if err != nil {
		d.answer <- false // decided above: the only send
		return BrowserPairingAnswer{}, err
	}
	d.pairID = pid
	d.answer <- true
	return BrowserPairingAnswer{Paired: true, Code: d.pend.CodeA()}, nil
}

// denyPairing denies the open dialog id.
func (a *App) denyPairing(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.browser
	if h == nil {
		return CodeNotFound
	}
	d := h.dialog
	if d == nil {
		return CodeNotFound
	}
	if d.id != id {
		return CodeNotFound
	}
	d.deny()
	return nil
}

// browserSession runs one session (BX-14…BX-17); pk is the passkey request that the connection may carry.
func (a *App) browserSession(ctx context.Context, bc bconn, attach, hello browserext.Outer, pk *ceremony) {
	rec, code := a.lookupPairing(hello.ID, attach.Caller, bc.c)
	if code != "" {
		_ = bc.write(browserext.ErrorMessage(code))
		return
	}
	ss, ok, _ := browserext.AcceptHello(hello, rec.Key, rec.Caller) // a stored 32-byte key and a checked caller
	defer ss.Wipe()
	_ = bc.write(ok) // a broken connection shows in the read
	pid := hex.EncodeToString(rec.ID)
	for {
		b, err := bc.read()
		if err != nil {
			return
		}
		m, err := browserext.ParseFromExtension(b)
		if err != nil {
			return
		}
		req, err := ss.Open(m)
		if err != nil {
			return
		}
		var answer []byte
		end := false
		switch req.Op { // the passkey requests wait for the user and take App.mu only in between
		case browserext.OpPasskeyBegin:
			answer = pk.begin(pid, req)
		case browserext.OpPasskeyFinish:
			if answer = pk.finish(ctx); answer == nil {
				return
			}
		default:
			answer, end = a.browserRequest(ctx, bc.c, pid, req)
		}
		res, err := ss.Seal(answer)
		invariant(err) // every answer is within MaxAnswer (core/browserext)
		_ = bc.write(res)
		if end {
			return
		}
	}
}

// lookupPairing finds the pairing of a hello and registers the connection under it.
func (a *App) lookupPairing(id []byte, caller string, c net.Conn) (browserRecord, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.s
	if s == nil {
		return browserRecord{}, browserext.CodeLocked
	}
	p, err := s.pairings()
	if err != nil {
		return browserRecord{}, browserext.CodeUnpaired // a file that does not open (CS-14)
	}
	i := slices.IndexFunc(p.Pairings, func(r browserRecord) bool { return string(r.ID) == string(id) })
	if i < 0 {
		return browserRecord{}, browserext.CodeUnpaired
	}
	if p.Pairings[i].Caller != caller {
		return browserRecord{}, browserext.CodeUnpaired
	}
	a.browser.conns[c] = hex.EncodeToString(id)
	return p.Pairings[i], ""
}

// limitsOf returns the rate limits of a pairing.
func (h *browserHost) limitsOf(pid string) *pairLimits {
	l, ok := h.limits[pid]
	if !ok {
		l = &pairLimits{secrets: browserext.NewLimiter(browserext.SecretWindows...),
			candidates: browserext.NewLimiter(browserext.CandidateWindows...),
			writes:     browserext.NewLimiter(browserext.WriteWindows...)}
		h.limits[pid] = l
	}
	return l
}

// browserRequest answers one request; end reports that the connection ends after the answer (unpair).
func (a *App) browserRequest(ctx context.Context, self net.Conn, pid string, r browserext.Request) ([]byte, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, stop := a.interruptible(ctx)
	defer stop()
	s := a.s
	if s == nil {
		return browserext.ErrorAnswer(browserext.AnswerLocked), true
	}
	lim := a.browser.limitsOf(pid)
	now := a.cfg.Clock.Now()
	var out []byte
	var err error
	switch r.Op {
	case browserext.OpStatus:
		return browserext.EmptyAnswer(), false
	case browserext.OpUnpair:
		return a.unpairLocked(s, pid, self), true
	case browserext.OpCandidates:
		if !lim.candidates.Allow(now) {
			return browserext.ErrorAnswer(browserext.AnswerRate), false
		}
		return browserext.CandidatesAnswer(s.browserCandidates(r.Target), s.passkeyFits(r.Origin), s.rec.verifier() != ""), false
	case browserext.OpLogin, browserext.OpTOTP:
		if !lim.secrets.Allow(now) {
			return browserext.ErrorAnswer(browserext.AnswerRate), false
		}
		out, err = s.browserSecret(pid, r, now)
	default: // save, update
		if !lim.writes.Allow(now) {
			return browserext.ErrorAnswer(browserext.AnswerRate), false
		}
		out, err = s.browserWrite(ctx, r)
		a.agentReloadLocked()
	}
	if err != nil {
		return browserext.ErrorAnswer(answerCode(err)), false
	}
	a.startIdle() // the user picked something (BX-17)
	return out, false
}

// answerCode maps an error to the codes of an inner answer (§6).
func answerCode(err error) string {
	switch c := codeOf(err); c { //nolint:exhaustive // every other code is AnswerUnknown (§6)
	case CodeLocked, CodeNotFound, CodeInvalid, CodeUnavailable, CodeIntegrity, CodeWithheld:
		return string(c)
	}
	return browserext.AnswerUnknown
}

// unpairLocked removes the pairing of the session (unpair from the extension); the session's own connection ends
// after the answer.
func (a *App) unpairLocked(s *session, pid string, self net.Conn) []byte {
	if err := a.removePairingLocked(s, pid, self); err != nil {
		return browserext.ErrorAnswer(answerCode(err))
	}
	return browserext.EmptyAnswer()
}

// removePairingLocked deletes a pairing and ends its connections except keep (BX-13). a.mu is held.
func (a *App) removePairingLocked(s *session, pid string, keep net.Conn) error {
	if err := s.removePairingFile(pid); err != nil {
		return err
	}
	id, _ := hex.DecodeString(pid) // removePairingFile accepted it
	_ = s.dropReleases(id)         // its release log (BX-42); a log that cannot be written keeps records nobody lists
	h := a.browser
	if h == nil {
		return nil
	}
	delete(h.limits, pid)
	for c, p := range h.conns {
		if p != pid {
			continue
		}
		if c != keep {
			_ = c.Close()
		}
	}
	return nil
}

// browserCandidates returns the live logins matching the target, by title (BX-23).
func (s *session) browserCandidates(t autofill.Target) []browserext.Candidate {
	out := []browserext.Candidate{}
	for _, e := range s.releasable() {
		if !fillable(e, t) {
			continue
		}
		out = append(out, browserext.Candidate{ID: itemID(e.key), Title: e.plain.Title,
			Username: firstField(e.plain, items.KindUsername), TOTP: e.plain.TOTP != nil})
	}
	slices.SortFunc(out, func(a, b browserext.Candidate) int {
		if c := strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// passkeyFits reports whether a passkey may be asked for from origin (BX-48).
func (s *session) passkeyFits(origin string) bool {
	site, err := webauthn.NewSite(origin, "")
	for err == nil {
		if len(s.passkeys(site.RPID, allowed(nil))) > 0 {
			return true
		}
		_, site.RPID, _ = strings.Cut(site.RPID, ".")
		err = site.CheckRPID()
	}
	return false
}

// browserSecret answers login and totp (BX-23) after it logged the release (BX-42): a release that cannot be logged
// is not sent.
func (s *session) browserSecret(pid string, r browserext.Request, now time.Time) ([]byte, error) {
	e, err := s.fillableItem(r.ID, r.Target)
	if err != nil {
		return nil, err
	}
	out, err := s.secretAnswer(e, r, now)
	if err != nil {
		return nil, err
	}
	if err := s.logRelease(pid, e, r.Origin, r.Op, now); err != nil {
		return nil, CodeUnavailable
	}
	s.touchRecent(e.key)
	return out, nil
}

func (s *session) secretAnswer(e *entry, r browserext.Request, now time.Time) ([]byte, error) {
	if r.Op == browserext.OpLogin {
		b, err := browserext.LoginAnswer(firstField(e.plain, items.KindUsername), firstField(e.plain, items.KindPassword))
		if err != nil {
			return nil, CodeInvalid
		}
		return b, nil
	}
	c, err := s.totp(r.ID, now)
	if err != nil {
		return nil, err
	}
	left := (c.ValidUntil - now.UnixMilli() + 999) / 1000
	return browserext.TOTPAnswer(c.Code, uint64(max(left, 0))), nil
}

// browserWrite answers save and update (BX-24).
func (s *session) browserWrite(ctx context.Context, r browserext.Request) ([]byte, error) {
	if r.Op == browserext.OpSave {
		draft := ItemDraft{Type: items.TypeLogin, Title: r.Title, URLs: []string{r.Origin}, Fields: []DraftField{
			{Kind: items.KindUsername, Value: ptr(r.Username)}, {Kind: items.KindPassword, Value: ptr(r.Password)}}}
		id, err := s.create(ctx, s.personal().String(), draft)
		if err := stored(err); err != nil { // a change that is only not read back must not be offered again
			return nil, err
		}
		return browserext.SaveAnswer(id), nil
	}
	e, err := s.fillableItem(r.ID, r.Target)
	if err != nil {
		return nil, err
	}
	if firstField(e.plain, items.KindPassword) == r.Password {
		return browserext.UpdateAnswer(false), nil
	}
	// The password field of the current revision is replaced, also if another device changed the item meanwhile.
	err = s.write(ctx, e.vault, e.item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		old, err := nextOf(k, cur, noAttachment)
		if err != nil {
			return nil, err
		}
		p := *old
		p.Fields = slices.Clone(old.Fields)
		i := slices.IndexFunc(p.Fields, func(f items.Field) bool { return f.Kind == items.KindPassword })
		if i < 0 {
			p.Fields = append(p.Fields, items.Field{Kind: items.KindPassword, Value: r.Password})
		} else {
			p.Fields[i].Value = r.Password
		}
		p.StampPassword(old, s.app.now())
		return &p, nil
	})
	if err := stored(err); err != nil {
		return nil, err
	}
	return browserext.UpdateAnswer(true), nil
}

// browserRecord is one pairing in the file browser-pairings (14 BX-13, 07 CS-14).
type browserRecord struct {
	ID      []byte `cbor:"id"`
	Caller  string `cbor:"caller"`
	Browser string `cbor:"browser"`
	Key     []byte `cbor:"key"`
	Created uint64 `cbor:"created"`
}

// browserPairings is the content of the file.
type browserPairings struct {
	V        uint64          `cbor:"v"`
	Pairings []browserRecord `cbor:"pairings"`
	Counter  uint64          `cbor:"counter"`
}

// sealedFile is the stored form of CS-4.
type sealedFile struct {
	V       uint64 `cbor:"v"`
	Counter uint64 `cbor:"counter"`
	Sealed  []byte `cbor:"sealed"`
}

// errPairingsFile reports a pairing file that does not open (CS-14).
var errPairingsFile = errors.New("the browser pairing file does not open")

// maxPairingsFile bounds the stored file before it is decoded.
const maxPairingsFile = 64 << 10

// pairings loads the pairing file of the unlocked device (empty without a file).
func (s *session) pairings() (*browserPairings, error) {
	p := &browserPairings{V: 1}
	b, err := s.app.files().Load(filePairings)
	if errors.Is(err, sync.ErrNotFound) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > maxPairingsFile {
		return nil, errPairingsFile
	}
	var f sealedFile
	if err := cbor.Unmarshal(b, &f); err != nil {
		return nil, errPairingsFile
	}
	pt, err := devicelayer.OpenFile(s.sk, s.rec.Authority, filePairings, f.Counter, f.Sealed)
	if err != nil {
		return nil, errPairingsFile
	}
	if err := cbor.Unmarshal(pt, p); err != nil {
		return nil, errPairingsFile
	}
	if p.Counter != f.Counter {
		return nil, errPairingsFile
	}
	return p, nil
}

// editPairings loads the file, applies fn and stores it with the next counter.
func (s *session) editPairings(fn func(p *browserPairings) error) error {
	p, err := s.pairings()
	if err != nil {
		return err
	}
	if err := fn(p); err != nil {
		return err
	}
	p.Counter++
	pt, _ := cbor.Marshal(p) // fixed types always encode
	b, _ := cbor.Marshal(sealedFile{V: 1, Counter: p.Counter,
		Sealed: devicelayer.SealFile(s.sk, s.rec.Authority, filePairings, p.Counter, pt)})
	return s.app.files().Save(filePairings, b)
}

// browserExtensions is listBrowserExtensions.
func (s *session) browserExtensions() ([]BrowserExtension, error) {
	p, err := s.pairings()
	if err != nil {
		return nil, CodeIntegrity
	}
	out := []BrowserExtension{}
	for _, r := range p.Pairings {
		out = append(out, BrowserExtension{ID: hex.EncodeToString(r.ID), Browser: r.Browser, Caller: r.Caller,
			Created: iso(time.Unix(int64(r.Created), 0))}) //nolint:gosec // G115: clock seconds
	}
	return out, nil
}

// GetBrowserPairing returns the open pairing dialog of a browser extension, null if there is none (spec/14
// BX-11). Like GetSshConfirmation it does not count as user activity.
func (b *Bindings) GetBrowserPairing() (*BrowserPairingRequest, error) {
	if err := b.ready(); err != nil {
		return nil, err
	}
	return b.app.browserPairing(), nil
}

// AnswerBrowserPairing checks the code the user typed from the extension; on a match the pairing is stored and the
// answer carries the code to type into the extension.
func (b *Bindings) AnswerBrowserPairing(id, code string) (BrowserPairingAnswer, error) {
	return on(b, func(_ context.Context, s *session) (BrowserPairingAnswer, error) {
		return b.app.answerPairing(s, id, code)
	})
}

// DenyBrowserPairing denies the open pairing dialog.
func (b *Bindings) DenyBrowserPairing(id string) error {
	return do(b, func(context.Context) error { return b.app.denyPairing(id) })
}

// BrowserSetup is the command that connects the browsers of this computer to the app (BX-32), "" if it is not known.
func (b *Bindings) BrowserSetup() (string, error) {
	return run(b, func(context.Context) (string, error) { return b.app.cfg.BrowserSetup, nil })
}

// CopyBrowserSetup copies the command of BrowserSetup.
func (b *Bindings) CopyBrowserSetup() error {
	return do(b, func(context.Context) error { return b.app.cfg.Clipboard.SetText(b.app.cfg.BrowserSetup) })
}

// ListBrowserExtensions lists the paired extensions (BX-13).
func (b *Bindings) ListBrowserExtensions() ([]BrowserExtension, error) {
	return on(b, func(_ context.Context, s *session) ([]BrowserExtension, error) { return s.browserExtensions() })
}

// RemoveBrowserExtension removes a pairing and ends its connections.
func (b *Bindings) RemoveBrowserExtension(id string) error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) {
		return struct{}{}, b.app.removePairingLocked(s, id, nil)
	})
	return err
}

// removePairingFile removes a pairing from the file.
func (s *session) removePairingFile(pid string) error {
	id, err := hex.DecodeString(pid)
	if err != nil {
		return CodeNotFound
	}
	return s.editPairings(func(p *browserPairings) error {
		n := len(p.Pairings)
		p.Pairings = slices.DeleteFunc(p.Pairings, func(r browserRecord) bool { return string(r.ID) == string(id) })
		if len(p.Pairings) == n {
			return CodeNotFound
		}
		return nil
	})
}
