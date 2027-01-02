package vaultapp

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/nmhost"
)

const extCaller = "symbolon@symbolon.space"

// bdesk is a paired, unlocked app with logins and a served extension channel.
type bdesk struct {
	*desk
	sock      string
	attention chan bool
	prompts   chan PromptEvent
	untracked chan struct{}
	mailID    string
}

// conns returns the number of connections the app counts.
func (b *bdesk) conns() int {
	b.app.mu.Lock()
	defer b.app.mu.Unlock()
	return len(b.app.browser.conns)
}

// waitConns waits until the app counts at most n connections (the server notices a closed client
// asynchronously; every connection that leaves the count signals untracked).
func (b *bdesk) waitConns(n int) {
	b.w.t.Helper()
	for b.conns() > n {
		select {
		case <-b.untracked:
		case <-time.After(10 * time.Second):
			b.w.t.Fatalf("still %d connections, want %d", b.conns(), n)
		}
	}
}

func browserDesk(t *testing.T) *bdesk {
	w, x := paired(t)
	pv := w.phone.personal()
	mail := logs.NewID()
	w.phone.put(pv, mail, fillLogin("Mail", []string{"https://mail.example.org"}, user("alice"), pass("mail-pw")))
	w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "Code", URLs: []string{"https://mail.example.org"},
		Fields: []items.Field{user("bob"), pass("bob-pw")}, TOTP: &items.TOTP{Secret: []byte("12345678901234567890")}})
	w.phone.put(pv, logs.NewID(), fillLogin("Other", []string{"https://other.example"}, user("carol"), pass("x")))
	_, err := x.b.SyncNow()
	must(t, err)
	dir, err := os.MkdirTemp("", "bx")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	b := &bdesk{desk: x, sock: filepath.Join(dir, "s", "browser.sock"), attention: make(chan bool, 64), prompts: make(chan PromptEvent, 64),
		untracked: make(chan struct{}, 256), mailID: itemID(key{vault: pv, item: mail})}
	must(t, x.app.ServeBrowser(b.sock, func(on bool) { b.attention <- on }, func(e PromptEvent) { b.prompts <- e }))
	x.app.mu.Lock()
	x.app.browser.untracked = func() {
		select {
		case b.untracked <- struct{}{}:
		default:
		}
	}
	x.app.mu.Unlock()
	must(t, x.app.ServeBrowser(b.sock, nil, nil)) // a second call keeps the first channel
	return b
}

// ext is a fake extension behind a fake host: it speaks frames on the app's socket.
type ext struct {
	t *testing.T
	c net.Conn
}

func (b *bdesk) connect(caller string) *ext {
	b.w.t.Helper()
	c, err := net.Dial("unix", b.sock)
	must(b.w.t, err)
	b.w.t.Cleanup(func() { _ = c.Close() })
	e := &ext{t: b.w.t, c: c}
	e.send(browserext.Outer{T: browserext.TAttach, Caller: caller, Browser: "/usr/lib/firefox/firefox"})
	return e
}

func (e *ext) send(m browserext.Outer) {
	e.t.Helper()
	must(e.t, nmhost.WriteFrame(e.c, binary.BigEndian, m.Marshal()))
}

// recv reads the next message; nil when the app closed the connection.
func (e *ext) recv() *browserext.Outer {
	e.t.Helper()
	_ = e.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := nmhost.ReadFrame(e.c, binary.BigEndian)
	if err != nil {
		return nil
	}
	m, err := browserext.ParseFromApp(b)
	must(e.t, err)
	return &m
}

func (e *ext) wantError(code string) {
	e.t.Helper()
	m := e.recv()
	if m == nil || m.T != browserext.TError || m.Code != code {
		e.t.Fatalf("want error %s, got %+v", code, m)
	}
}

func (e *ext) wantClosed() {
	e.t.Helper()
	if m := e.recv(); m != nil {
		e.t.Fatalf("connection still open: %+v", m)
	}
}

// startPairing sends commit and reveal and returns the client pairing and code_e once the dialog is open.
func (b *bdesk) startPairing(e *ext, caller string) (*browserext.ClientPairing, string) {
	b.w.t.Helper()
	cp, commit := browserext.NewClientPairing(caller)
	e.send(commit)
	keys := e.recv()
	if keys == nil || keys.T != browserext.TPairKeys {
		b.w.t.Fatalf("pair-keys: %+v", keys)
	}
	reveal, code, err := cp.Keys(*keys)
	must(b.w.t, err)
	e.send(reveal)
	if !<-b.attention {
		b.w.t.Fatal("no dialog")
	}
	return cp, code
}

// pairExt pairs a fake extension and returns id and key.
func (b *bdesk) pairExt(caller string) ([]byte, crypto.Secret) {
	b.w.t.Helper()
	e := b.connect(caller)
	cp, code := b.startPairing(e, caller)
	d, err := b.b.GetBrowserPairing()
	must(b.w.t, err)
	if d == nil || d.Caller != caller || d.TriesLeft != 3 || d.Program != "/usr/lib/firefox/firefox" {
		b.w.t.Fatalf("dialog %+v", d)
	}
	ans, err := b.b.AnswerBrowserPairing(d.ID, code[:4]+" "+code[4:])
	must(b.w.t, err)
	if !ans.Paired || len(ans.Code) != 6 {
		b.w.t.Fatalf("answer %+v", ans)
	}
	done := e.recv()
	if done == nil || done.T != browserext.TPairDone {
		b.w.t.Fatalf("pair-done %+v", done)
	}
	if <-b.attention {
		b.w.t.Fatal("dialog not closed")
	}
	id, key, err := cp.Done(*done, ans.Code)
	must(b.w.t, err)
	_ = e.c.Close()
	return id, key
}

// session is a session of a paired fake extension.
type session2 struct {
	*ext
	cs *browserext.ClientSession
}

func (b *bdesk) session(id []byte, key crypto.Secret, caller string) *session2 {
	b.w.t.Helper()
	e := b.connect(caller)
	cs, hello := browserext.NewClientSession(id, key, caller)
	e.send(hello)
	ok := e.recv()
	if ok == nil || ok.T != browserext.THelloOK {
		b.w.t.Fatalf("hello-ok %+v", ok)
	}
	must(b.w.t, cs.Accept(*ok))
	return &session2{ext: e, cs: cs}
}

// call sends a request and decodes the answer into v; it returns the error code ("" for ok).
func (s *session2) call(r browserext.Request, v any) string {
	s.t.Helper()
	m, err := s.cs.Request(r)
	must(s.t, err)
	s.send(m)
	res := s.recv()
	if res == nil {
		s.t.Fatalf("%s: connection closed", r.Op)
	}
	pt, err := s.cs.Answer(*res)
	must(s.t, err)
	var a struct {
		OK    json.RawMessage `json:"ok"`
		Error string          `json:"error"`
	}
	must(s.t, json.Unmarshal(pt, &a))
	if a.Error != "" {
		return a.Error
	}
	if v != nil {
		must(s.t, json.Unmarshal(a.OK, v))
	}
	return ""
}

const mailOrigin = "https://mail.example.org"

type candidates struct{ Items []browserext.Candidate }

func TestBrowserPairAndUse(t *testing.T) {
	b := browserDesk(t)
	if d, _ := b.b.GetBrowserPairing(); d != nil {
		t.Fatal("dialog without pairing")
	}
	id, key := b.pairExt(extCaller)
	list, err := b.b.ListBrowserExtensions()
	must(t, err)
	if len(list) != 1 || list[0].Caller != extCaller || list[0].Browser != browserext.BrowserFirefox {
		t.Fatalf("list %+v", list)
	}
	s := b.session(id, key, extCaller)
	if code := s.call(browserext.Request{Op: browserext.OpStatus}, nil); code != "" {
		t.Fatal(code)
	}
	var c candidates
	if code := s.call(browserext.Request{Op: browserext.OpCandidates, Origin: mailOrigin}, &c); code != "" {
		t.Fatal(code)
	}
	// "Mail" of paired() (alice@example.org) and the one of browserDesk (alice) both match.
	if len(c.Items) != 3 || c.Items[0].Title != "Code" || !c.Items[0].TOTP || c.Items[1].TOTP {
		t.Fatalf("candidates %+v", c.Items)
	}
	var login struct{ Username, Password string }
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: b.mailID}, &login); code != "" {
		t.Fatal(code)
	}
	if login.Username != "alice" || login.Password != "mail-pw" {
		t.Fatalf("login %+v", login)
	}
	// The origin is checked again: another page gets nothing (AF-6), an unknown id neither.
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: "https://other.example", ID: b.mailID}, nil); code != "not-found" {
		t.Fatalf("other origin: %s", code)
	}
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: "x"}, nil); code != "not-found" {
		t.Fatalf("unknown id: %s", code)
	}
	var totp struct {
		Code     string
		ValidFor int
	}
	if code := s.call(browserext.Request{Op: browserext.OpTOTP, Origin: mailOrigin, ID: c.Items[0].ID}, &totp); code != "" {
		t.Fatal(code)
	}
	if len(totp.Code) != 6 || totp.ValidFor < 1 || totp.ValidFor > 30 {
		t.Fatalf("totp %+v", totp)
	}
	if code := s.call(browserext.Request{Op: browserext.OpTOTP, Origin: mailOrigin, ID: b.mailID}, nil); code != "not-found" {
		t.Fatalf("totp without seed: %s", code)
	}
	var upd struct{ Changed bool }
	if code := s.call(browserext.Request{Op: browserext.OpUpdate, Origin: mailOrigin, ID: b.mailID, Password: "mail-pw"}, &upd); code != "" || upd.Changed {
		t.Fatalf("unchanged update: %s %+v", code, upd)
	}
	if code := s.call(browserext.Request{Op: browserext.OpUpdate, Origin: mailOrigin, ID: b.mailID, Password: "new-pw"}, &upd); code != "" || !upd.Changed {
		t.Fatalf("update: %s %+v", code, upd)
	}
	if code := s.call(browserext.Request{Op: browserext.OpUpdate, Origin: "https://other.example", ID: b.mailID, Password: "p"}, nil); code != "not-found" {
		t.Fatalf("update of another origin: %s", code)
	}
	_ = s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: b.mailID}, &login)
	if login.Password != "new-pw" {
		t.Fatalf("after update %+v", login)
	}
	var saved struct{ ID string }
	if code := s.call(browserext.Request{Op: browserext.OpSave, Origin: "https://new.example", Title: "New",
		Username: "dave", Password: "dave-pw"}, &saved); code != "" || saved.ID == "" {
		t.Fatalf("save: %s", code)
	}
	_ = s.call(browserext.Request{Op: browserext.OpCandidates, Origin: "https://new.example"}, &c)
	if len(c.Items) != 1 || c.Items[0].Username != "dave" || c.Items[0].ID != saved.ID {
		t.Fatalf("saved login %+v", c.Items)
	}
	// unpair ends the session and removes the pairing.
	if code := s.call(browserext.Request{Op: browserext.OpUnpair}, nil); code != "" {
		t.Fatal(code)
	}
	s.wantClosed()
	if list, _ := b.b.ListBrowserExtensions(); len(list) != 0 {
		t.Fatalf("still paired: %+v", list)
	}
	e := b.connect(extCaller)
	_, hello := browserext.NewClientSession(id, key, extCaller)
	e.send(hello)
	e.wantError(browserext.CodeUnpaired)
}

func TestBrowserPairingDenied(t *testing.T) {
	b := browserDesk(t)
	// Three wrong codes deny.
	e := b.connect(extCaller)
	b.startPairing(e, extCaller)
	d, _ := b.b.GetBrowserPairing()
	if _, err := b.b.AnswerBrowserPairing("other", "1"); !errors.Is(err, CodeNotFound) {
		t.Fatalf("other dialog: %v", err)
	}
	for left := 2; left >= 0; left-- {
		ans, err := b.b.AnswerBrowserPairing(d.ID, "00000000")
		must(t, err)
		if ans.Paired || ans.TriesLeft != left {
			t.Fatalf("answer %+v", ans)
		}
	}
	e.wantError(browserext.CodeDenied)
	if <-b.attention {
		t.Fatal("dialog not closed")
	}
	// Denied by the user.
	e = b.connect(extCaller)
	b.startPairing(e, extCaller)
	d, _ = b.b.GetBrowserPairing()
	if err := b.b.DenyBrowserPairing("other"); !errors.Is(err, CodeNotFound) {
		t.Fatal("deny of another dialog")
	}
	must(t, b.b.DenyBrowserPairing(d.ID))
	e.wantError(browserext.CodeDenied)
	<-b.attention
	// A reveal that does not open the commitment is a denial without a dialog: the third one.
	e = b.connect(extCaller)
	cp, commit := browserext.NewClientPairing(extCaller)
	e.send(commit)
	keys := e.recv()
	reveal, _, _ := cp.Keys(*keys)
	reveal.Nonce = bytes.Repeat([]byte{1}, 32)
	e.send(reveal)
	e.wantError(browserext.CodeDenied)
	// After three denials in ten minutes every pairing is refused.
	e = b.connect(extCaller)
	_, commit = browserext.NewClientPairing(extCaller)
	e.send(commit)
	e.wantError(browserext.CodeRate)
	b.w.clock.advance(10 * time.Minute)
	must(t, b.b.Unlock()) // the idle lock struck meanwhile
	if err := b.b.DenyBrowserPairing("1"); !errors.Is(err, CodeNotFound) {
		t.Fatal("deny without dialog")
	}
	e = b.connect(extCaller)
	b.startPairing(e, extCaller)
	// A second pairing while one is open is busy.
	e2 := b.connect(extCaller)
	_, commit = browserext.NewClientPairing(extCaller)
	e2.send(commit)
	e2.wantError(browserext.CodeBusy)
	// The dialog times out after two minutes.
	b.w.clock.advance(pairingDialogTime)
	e.wantError(browserext.CodeDenied)
	<-b.attention
}

func TestBrowserPairingAndLock(t *testing.T) {
	b := browserDesk(t)
	e := b.connect(extCaller)
	b.startPairing(e, extCaller)
	b.app.Lock() // ends the connection and denies the dialog
	e.wantClosed()
	<-b.attention
	if _, err := b.b.AnswerBrowserPairing("1", "1"); !errors.Is(err, CodeLocked) {
		t.Fatalf("answer while locked: %v", err)
	}
	e = b.connect(extCaller)
	_, commit := browserext.NewClientPairing(extCaller)
	e.send(commit)
	e.wantError(browserext.CodeLocked)
	e = b.connect(extCaller)
	_, hello := browserext.NewClientSession(browserext.NewID(), bytes.Repeat([]byte{1}, 32), extCaller)
	e.send(hello)
	e.wantError(browserext.CodeLocked)
}

func TestBrowserSessionRules(t *testing.T) {
	b := browserDesk(t)
	id, key := b.pairExt(extCaller)
	chrome := "chrome-extension://" + strings.Repeat("a", 32) + "/"
	// Another caller with the same pairing id is unpaired.
	e := b.connect(chrome)
	_, hello := browserext.NewClientSession(id, key, chrome)
	e.send(hello)
	e.wantError(browserext.CodeUnpaired)
	// A replayed request ends the connection.
	s := b.session(id, key, extCaller)
	req, _ := s.cs.Request(browserext.Request{Op: browserext.OpStatus})
	s.send(req)
	if s.recv() == nil {
		t.Fatal("no answer")
	}
	s.send(req)
	s.wantClosed()
	// A message of another type within a session ends it too, and so does a request without the key.
	s = b.session(id, key, extCaller)
	s.send(browserext.Outer{T: browserext.TPairCommit, Commit: bytes.Repeat([]byte{1}, 32)})
	s.wantClosed()
	// Rate limit of secrets: 10 per minute.
	s = b.session(id, key, extCaller)
	for i := range 10 {
		if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: b.mailID}, nil); code != "" {
			t.Fatalf("login %d: %s", i, code)
		}
	}
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: b.mailID}, nil); code != "rate" {
		t.Fatalf("eleventh login: %s", code)
	}
	b.w.clock.advance(time.Minute)
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: b.mailID}, nil); code != "" {
		t.Fatalf("after a minute: %s", code)
	}
	// Removing the pairing in the app ends its sessions.
	list, _ := b.b.ListBrowserExtensions()
	must(t, b.b.RemoveBrowserExtension(list[0].ID))
	s.wantClosed()
	if err := b.b.RemoveBrowserExtension(list[0].ID); !errors.Is(err, CodeNotFound) {
		t.Fatalf("second removal: %v", err)
	}
	if err := b.b.RemoveBrowserExtension("zz"); !errors.Is(err, CodeNotFound) {
		t.Fatalf("bad id: %v", err)
	}
	// Locking ends a session.
	id, key = b.pairExt(extCaller)
	s = b.session(id, key, extCaller)
	b.app.Lock()
	s.wantClosed()
}

func TestBrowserLimits(t *testing.T) {
	b := browserDesk(t)
	id, key := b.pairExt(extCaller)
	s := b.session(id, key, extCaller)
	for range 120 {
		_ = s.call(browserext.Request{Op: browserext.OpCandidates, Origin: mailOrigin}, nil)
	}
	if code := s.call(browserext.Request{Op: browserext.OpCandidates, Origin: mailOrigin}, nil); code != "rate" {
		t.Fatalf("candidates: %s", code)
	}
	for i := range 20 {
		if code := s.call(browserext.Request{Op: browserext.OpUpdate, Origin: mailOrigin, ID: b.mailID, Password: "mail-pw"}, nil); code != "" {
			t.Fatalf("write %d: %s", i, code)
		}
	}
	if code := s.call(browserext.Request{Op: browserext.OpSave, Origin: mailOrigin, Title: "t", Username: "u", Password: "p"}, nil); code != "rate" {
		t.Fatalf("writes: %s", code)
	}
	// At most 32 pairings.
	must(t, b.app.s.editPairings(func(p *browserPairings) error {
		for range maxPairings - 1 {
			p.Pairings = append(p.Pairings, browserRecord{ID: browserext.NewID(), Caller: extCaller, Key: key})
		}
		return nil
	}))
	e := b.connect(extCaller)
	_, code := b.startPairing(e, extCaller)
	d, _ := b.b.GetBrowserPairing()
	if _, err := b.b.AnswerBrowserPairing(d.ID, code); !errors.Is(err, CodeInvalid) {
		t.Fatalf("33rd pairing: %v", err)
	}
	e.wantError(browserext.CodeDenied)
	<-b.attention
	// At most 16 connections; the 17th is closed at once. Start from none: close the session and wait until the
	// app has let go of every earlier connection (it notices a closed client asynchronously).
	_ = s.c.Close()
	_ = e.c.Close()
	b.waitConns(0)
	// Each connection is served (a hello answered) before the next opens, so all of them are counted.
	var conns []*ext
	_, hello := browserext.NewClientSession(id, key, extCaller)
	for range maxBrowserConns {
		c := b.connect(extCaller)
		c.send(hello)
		if m := c.recv(); m == nil || m.T != browserext.THelloOK {
			t.Fatalf("connection %d: %+v", len(conns), m)
		}
		conns = append(conns, c)
	}
	if n := b.conns(); n != maxBrowserConns {
		t.Fatalf("%d connections counted", n)
	}
	// The 17th: the app closes it without reading, so the attach may or may not get through.
	c, err := net.Dial("unix", b.sock)
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	_ = nmhost.WriteFrame(c, binary.BigEndian, browserext.Outer{T: browserext.TAttach, Caller: extCaller}.Marshal())
	(&ext{t: t, c: c}).wantClosed()
	// A closed connection frees its slot.
	_ = conns[1].c.Close()
	b.waitConns(maxBrowserConns - 1)
	again := b.connect(extCaller)
	again.send(hello)
	if m := again.recv(); m == nil || m.T != browserext.THelloOK {
		t.Fatalf("connection after a slot was freed: %+v", m)
	}
}

func TestBrowserPairingExtensionLeaves(t *testing.T) {
	b := browserDesk(t)
	// The extension closes its port while the dialog is open: the dialog ends at once and the slot is free.
	e := b.connect(extCaller)
	b.startPairing(e, extCaller)
	_ = e.c.Close()
	if <-b.attention {
		t.Fatal("dialog not closed")
	}
	b.waitConns(0)
	if d, _ := b.b.GetBrowserPairing(); d != nil {
		t.Fatalf("dialog still open: %+v", d)
	}
	// It sends something while the dialog is open: denied as well.
	e = b.connect(extCaller)
	b.startPairing(e, extCaller)
	e.send(browserext.Outer{T: browserext.THello, ID: browserext.NewID(), Nonce: bytes.Repeat([]byte{1}, 32)})
	e.wantError(browserext.CodeDenied)
	<-b.attention
	// An answer still pairs after the watcher was stopped, and the connection goes on with a session.
	id, key := b.pairExt(extCaller)
	s := b.session(id, key, extCaller)
	if code := s.call(browserext.Request{Op: browserext.OpStatus}, nil); code != "" {
		t.Fatal(code)
	}
}

func TestBrowserBadPeers(t *testing.T) {
	b := browserDesk(t)
	// The first frame must be attach.
	c, err := net.Dial("unix", b.sock)
	must(t, err)
	e := &ext{t: t, c: c}
	_, hello := browserext.NewClientSession(browserext.NewID(), bytes.Repeat([]byte{1}, 32), extCaller)
	e.send(hello)
	e.wantClosed()
	// A message outside the extension's direction after attach.
	e = b.connect(extCaller)
	e.send(browserext.Outer{T: browserext.THelloOK, Nonce: bytes.Repeat([]byte{1}, 32)})
	e.wantClosed()
	// A request before hello.
	e = b.connect(extCaller)
	e.send(browserext.Outer{T: browserext.TReq, C: 1, Box: make([]byte, 80)})
	e.wantClosed()
	// A pairing whose reveal is replaced by another message, or never comes.
	e = b.connect(extCaller)
	_, commit := browserext.NewClientPairing(extCaller)
	e.send(commit)
	_ = e.recv()
	e.send(browserext.Outer{T: browserext.THello, ID: browserext.NewID(), Nonce: bytes.Repeat([]byte{1}, 32)})
	e.wantError(browserext.CodeDenied)
	e = b.connect(extCaller)
	e.send(commit)
	_ = e.recv()
	_ = e.c.Close()
	// A tampered pairing file: hello is unpaired, the list reports integrity.
	must(t, b.app.files().Save(filePairings, []byte{0xa0}))
	e = b.connect(extCaller)
	e.send(hello)
	e.wantError(browserext.CodeUnpaired)
	if _, err := b.b.ListBrowserExtensions(); !errors.Is(err, CodeIntegrity) {
		t.Fatalf("list: %v", err)
	}
}

func TestPairingsFile(t *testing.T) {
	b := browserDesk(t)
	s := b.app.s
	must(t, s.editPairings(func(p *browserPairings) error {
		p.Pairings = append(p.Pairings, browserRecord{ID: browserext.NewID(), Caller: extCaller, Key: make([]byte, 32)})
		return nil
	}))
	raw, err := b.app.files().Load(filePairings)
	must(t, err)
	if _, err := s.pairings(); err != nil {
		t.Fatal(err)
	}
	// Tampered ciphertext, another counter, an oversized file, a failing store.
	bad := append([]byte{}, raw...)
	bad[len(bad)-1] ^= 1
	for name, content := range map[string][]byte{"tampered": bad, "oversized": make([]byte, maxPairingsFile+1)} {
		must(t, b.app.files().Save(filePairings, content))
		if _, err := s.pairings(); !errors.Is(err, errPairingsFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := s.editPairings(func(*browserPairings) error { return nil }); !errors.Is(err, errPairingsFile) {
		t.Errorf("edit of a broken file: %v", err)
	}
	// A file whose content repeats another counter.
	pt, _ := cborMarshal(browserPairings{V: 1, Counter: 7})
	ct := devicelayer.SealFile(s.sk, s.rec.Authority, filePairings, 8, pt)
	f, _ := cborMarshal(sealedFile{V: 1, Counter: 8, Sealed: ct})
	must(t, b.app.files().Save(filePairings, f))
	if _, err := s.pairings(); !errors.Is(err, errPairingsFile) {
		t.Errorf("counter: %v", err)
	}
	ct = devicelayer.SealFile(s.sk, s.rec.Authority, filePairings, 8, []byte{0xff})
	f, _ = cborMarshal(sealedFile{V: 1, Counter: 8, Sealed: ct})
	must(t, b.app.files().Save(filePairings, f))
	if _, err := s.pairings(); !errors.Is(err, errPairingsFile) {
		t.Errorf("content: %v", err)
	}
	if answerCode(errors.New("x")) != browserext.AnswerUnknown || answerCode(CodeWithheld) != "withheld" {
		t.Error("answer codes")
	}
}

func cborMarshal(v any) ([]byte, error) { return cbor.Marshal(v) }

func TestBrowserWithoutChannel(t *testing.T) {
	_, x := paired(t)
	if d, err := x.b.GetBrowserPairing(); d != nil || err != nil {
		t.Fatal("dialog without channel")
	}
	if _, err := x.b.AnswerBrowserPairing("1", "1"); !errors.Is(err, CodeNotFound) {
		t.Fatalf("answer: %v", err)
	}
	if err := x.b.DenyBrowserPairing("1"); !errors.Is(err, CodeNotFound) {
		t.Fatalf("deny: %v", err)
	}
	must(t, x.app.s.editPairings(func(p *browserPairings) error {
		p.Pairings = append(p.Pairings, browserRecord{ID: []byte{1, 2}, Caller: extCaller, Browser: "firefox", Key: make([]byte, 32), Created: 5})
		return nil
	}))
	list, err := x.b.ListBrowserExtensions()
	must(t, err)
	if len(list) != 1 || list[0].ID != "0102" || list[0].Created != "1970-01-01T00:00:05Z" {
		t.Fatalf("list %+v", list)
	}
	must(t, x.b.RemoveBrowserExtension("0102"))
}

func TestBrowserUnpairBrokenFile(t *testing.T) {
	b := browserDesk(t)
	id, key := b.pairExt(extCaller)
	s := b.session(id, key, extCaller)
	must(t, b.app.files().Save(filePairings, []byte{0xa0}))
	if code := s.call(browserext.Request{Op: browserext.OpUnpair}, nil); code != "unknown" {
		t.Fatalf("unpair with a broken file: %s", code)
	}
}

func TestBrowserEdges(t *testing.T) {
	b := browserDesk(t)
	// A socket path in a directory of the wrong mode is refused.
	dir, err := os.MkdirTemp("", "bx")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	must(t, os.Chmod(dir, 0o777))
	_, y := paired(t)
	if err := y.app.ServeBrowser(filepath.Join(dir, "browser.sock"), func(bool) {}, func(PromptEvent) {}); err == nil {
		t.Fatal("served in an open directory")
	}
	// A connection that never attaches, or attaches with garbage.
	c, err := net.Dial("unix", b.sock)
	must(t, err)
	_ = c.Close()
	e := &ext{t: t}
	e.c, err = net.Dial("unix", b.sock)
	must(t, err)
	must(t, nmhost.WriteFrame(e.c, binary.BigEndian, []byte(`{"t":"attach"}`)))
	e.wantClosed()
	// A dialog reserved before the reveal is not shown and cannot be answered.
	e = b.connect(extCaller)
	_, commit := browserext.NewClientPairing(extCaller)
	e.send(commit)
	_ = e.recv()
	if d, _ := b.b.GetBrowserPairing(); d != nil {
		t.Fatal("dialog shown before the reveal")
	}
	if _, err := b.b.AnswerBrowserPairing("1", "1"); !errors.Is(err, CodeNotFound) {
		t.Fatalf("answer before the reveal: %v", err)
	}
	must(t, nmhost.WriteFrame(e.c, binary.BigEndian, []byte(`x`)))
	e.wantClosed()
	if _, err := b.b.AnswerBrowserPairing("1", "1"); !errors.Is(err, CodeNotFound) {
		t.Fatalf("answer without dialog: %v", err)
	}
	// Two pairings: removing one leaves the other's session open; garbage in a session ends it.
	id1, key1 := b.pairExt(extCaller)
	id2, key2 := b.pairExt(extCaller)
	s1 := b.session(id1, key1, extCaller)
	s2 := b.session(id2, key2, extCaller)
	list, _ := b.b.ListBrowserExtensions()
	must(t, b.b.RemoveBrowserExtension(list[0].ID))
	s1.wantClosed()
	if code := s2.call(browserext.Request{Op: browserext.OpStatus}, nil); code != "" {
		t.Fatal(code)
	}
	must(t, nmhost.WriteFrame(s2.c, binary.BigEndian, []byte(`x`)))
	s2.wantClosed()
	// A login without a password field gets one by update.
	pv := b.w.phone.personal()
	only := logs.NewID()
	b.w.phone.put(pv, only, fillLogin("Only user", []string{"https://only.example"}, user("erin")))
	_, err = b.b.SyncNow()
	must(t, err)
	s := b.session(id2, key2, extCaller)
	var upd struct{ Changed bool }
	if code := s.call(browserext.Request{Op: browserext.OpUpdate, Origin: "https://only.example",
		ID: itemID(key{vault: pv, item: only}), Password: "fresh"}, &upd); code != "" || !upd.Changed {
		t.Fatalf("update without password field: %s", code)
	}
	var login struct{ Username, Password string }
	_ = s.call(browserext.Request{Op: browserext.OpLogin, Origin: "https://only.example", ID: itemID(key{vault: pv, item: only})}, &login)
	if login.Password != "fresh" || login.Username != "erin" {
		t.Fatalf("login %+v", login)
	}
	// A request after the lock (the connection raced the lock) is answered locked.
	b.app.Lock()
	ans, end := b.app.browserRequest(t.Context(), nil, "x", browserext.Request{Op: browserext.OpStatus})
	if string(ans) != `{"error":"locked"}` || !end {
		t.Fatalf("locked request: %s %v", ans, end)
	}
	for c, want := range map[Code]string{CodeLocked: "locked", CodeInvalid: "invalid", CodeUnavailable: "unavailable",
		CodeIntegrity: "integrity", CodeNotFound: "not-found", CodeQuota: "unknown"} {
		if got := answerCode(c); got != want {
			t.Errorf("%s: %s", c, got)
		}
	}
}

func TestPairingsFileUnreadable(t *testing.T) {
	b := browserDesk(t)
	must(t, os.MkdirAll(filepath.Join(b.dir, filePairings), 0o700))
	if _, err := b.app.s.pairings(); err == nil || errors.Is(err, errPairingsFile) {
		t.Fatalf("unreadable file: %v", err)
	}
}

// TestBrowserPairingRevealDeadline: a commitment that is never revealed holds the pairing slot only for
// pairingRevealTime and counts as a denial, so a local process cannot keep the pairing busy (BX-11).
func TestBrowserPairingRevealDeadline(t *testing.T) {
	b := browserDesk(t)
	for range 3 {
		e := b.connect(extCaller)
		_, commit := browserext.NewClientPairing(extCaller)
		e.send(commit)
		if k := e.recv(); k == nil || k.T != browserext.TPairKeys {
			t.Fatalf("pair-keys: %+v", k)
		}
		e2 := b.connect(extCaller)
		e2.send(commit)
		e2.wantError(browserext.CodeBusy)
		b.w.clock.advance(pairingRevealTime)
		e.wantClosed()
		b.waitConns(0)
	}
	e := b.connect(extCaller)
	_, commit := browserext.NewClientPairing(extCaller)
	e.send(commit)
	e.wantError(browserext.CodeRate)
	select {
	case on := <-b.attention:
		t.Fatalf("a dialog was shown: %v", on)
	default:
	}
}

// TestBrowserPairingAnswerAfterDenial: the right code after the third wrong one, or after the dialog was denied
// otherwise (timeout, lock, the extension left), stores no pairing while the dialog is still closing (BX-11).
func TestBrowserPairingAnswerAfterDenial(t *testing.T) {
	b := browserDesk(t)
	denials := map[string]func(d *pairDialog){
		"three wrong codes": func(d *pairDialog) {
			ans, err := b.b.AnswerBrowserPairing(d.id, "00000000")
			must(t, err)
			if ans.Paired || ans.TriesLeft != 0 {
				t.Fatalf("wrong code: %+v", ans)
			}
		},
		"denied": func(d *pairDialog) { d.deny() },
	}
	for name, deny := range denials {
		cp, commit := browserext.NewClientPairing(extCaller)
		p, keys := browserext.StartPairing(extCaller, commit)
		reveal, code, err := cp.Keys(keys)
		must(t, err)
		pend, err := p.Reveal(reveal)
		must(t, err)
		d := &pairDialog{id: "x", caller: extCaller, pend: pend, tries: 1, answer: make(chan bool, 1)}
		b.app.mu.Lock()
		b.app.browser.dialog = d
		b.app.mu.Unlock()
		deny(d)
		ans, err := b.b.AnswerBrowserPairing(d.id, code)
		must(t, err)
		if ans.Paired || ans.TriesLeft != 0 || <-d.answer {
			t.Fatalf("%s: the right code still paired: %+v", name, ans)
		}
		b.app.mu.Lock()
		b.app.browser.dialog = nil
		b.app.mu.Unlock()
	}
	if list, err := b.b.ListBrowserExtensions(); err != nil || len(list) != 0 {
		t.Fatalf("pairings stored: %+v %v", list, err)
	}
}
