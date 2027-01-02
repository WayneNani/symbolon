package vaultapp

import (
	"bufio"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	stdsync "sync"
	"testing"

	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/nmhost"
)

// The app side of the end-to-end test of the browser extension in a real Chromium (OI-133, extension/e2e,
// docs/extension.md "Ende-zu-Ende-Test"). The test program there starts this test binary with
// -test.run '^TestBrowserE2E$' and drives it over stdin and stdout, one JSON object per line: the app (a paired,
// unlocked device on the memserver) serves the extension's socket, reports the pairing dialog and answers the
// commands below. It is part of the test binary only and skips in every normal test run.
//
//	in:  {"op":"answer","code":"…"}  types code_e into the open pairing dialog; out: {"op":"answer","code":code_a}
//	in:  {"op":"extensions"}         out: {"op":"extensions","count":n} (the paired extensions)
//	in:  {"op":"lock"} / {"op":"unlock"}
//	in:  {"op":"impostor"}           closes the app's socket and serves a stranger on its path (no K_pair)
//	in:  {"op":"passkey","kind":"create","answer":"confirm"}  waits for a passkey prompt and answers it (answerPasskey)
//	out: {"op":"ready","site":origin,"spki":hash} once (the website of serveSite), {"op":"dialog","open":bool} when the pairing dialog opens or closes
//
// The commands are answered in order; every answer echoes its op, an error is {"op":…,"error":"…"}. The test ends
// when stdin closes.

const (
	// e2eSocketEnv is the socket path (the host finds it as $XDG_RUNTIME_DIR/symbolon/browser.sock).
	e2eSocketEnv = "SYMBOLON_BROWSER_E2E_SOCKET"
	// e2eOriginEnv is the origin of the test page whose login the vault holds.
	e2eOriginEnv = "SYMBOLON_BROWSER_E2E_ORIGIN"
)

type e2eMsg struct {
	Op     string `json:"op"`
	Code   string `json:"code,omitempty"`
	Open   *bool  `json:"open,omitempty"`
	Count  *int   `json:"count,omitempty"`
	Site   string `json:"site,omitempty"`
	SPKI   string `json:"spki,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Answer string `json:"answer,omitempty"`
	Error  string `json:"error,omitempty"`
}

func TestBrowserE2E(t *testing.T) {
	sock, page := os.Getenv(e2eSocketEnv), os.Getenv(e2eOriginEnv)
	if sock == "" || page == "" {
		t.Skip("only for the browser end-to-end test (make extension-e2e)")
	}
	w, x := paired(t)
	pv := w.phone.personal()
	w.phone.put(pv, logs.NewID(), fillLogin("E2E-Anmeldung", []string{page}, user("e2e-user"), pass("e2e-pass-7Rq!")))
	w.phone.put(pv, logs.NewID(), fillLogin("Fremd", []string{"https://other.example.org"}, user("fremd"), pass("fremd-pw")))
	_, err := x.b.SyncNow()
	must(t, err)

	var mu stdsync.Mutex
	enc := json.NewEncoder(os.Stdout)
	emit := func(m e2eMsg) { // also called on the app's goroutines: no t.Fatal here
		mu.Lock()
		defer mu.Unlock()
		if err := enc.Encode(m); err != nil {
			t.Error(err)
		}
	}
	must(t, x.app.ServeBrowser(sock, func(on bool) { emit(e2eMsg{Op: "dialog", Open: &on}) }, func(PromptEvent) {}))
	site, spki := serveSite(t)
	emit(e2eMsg{Op: "ready", Site: site, SPKI: spki})

	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		var c e2eMsg
		must(t, json.Unmarshal(in.Bytes(), &c))
		out := e2eMsg{Op: c.Op}
		switch c.Op {
		case "answer":
			d, err := x.b.GetBrowserPairing()
			if err == nil && d == nil {
				err = CodeNotFound
			}
			if err == nil {
				var a BrowserPairingAnswer
				a, err = x.b.AnswerBrowserPairing(d.ID, c.Code)
				out.Code = a.Code
			}
			out.Error = errText(err)
		case "extensions":
			list, err := x.b.ListBrowserExtensions()
			n := len(list)
			out.Count, out.Error = &n, errText(err)
		case "lock":
			out.Error = errText(x.b.Lock())
		case "unlock":
			out.Error = errText(x.b.Unlock())
		case "passkey":
			out.Error = errText(answerPasskey(x, c.Kind, c.Answer))
		case "impostor":
			x.app.stopBrowser()
			out.Error = errText(serveImpostor(t, sock))
		default:
			out.Error = "unknown op"
		}
		emit(out)
	}
	must(t, in.Err())
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// serveImpostor serves a stranger on the socket path: it speaks the protocol but holds a K_pair of its own, as a
// program that took the socket while the app is not running (spec/14 §1, BX-14). It accepts every hello and answers
// each request with a candidate list sealed under its own key, which the extension must not accept.
func serveImpostor(t *testing.T, path string) error {
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go impostorConn(c)
		}
	}()
	return nil
}

func impostorConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	read := func(parse func([]byte) (browserext.Outer, error)) (browserext.Outer, bool) {
		b, err := nmhost.ReadFrame(c, binary.BigEndian)
		if err != nil {
			return browserext.Outer{}, false
		}
		m, err := parse(b)
		return m, err == nil
	}
	write := func(m browserext.Outer) bool { return nmhost.WriteFrame(c, binary.BigEndian, m.Marshal()) == nil }
	attach, ok := read(browserext.ParseAttach)
	if !ok {
		return
	}
	hello, ok := read(browserext.ParseFromExtension)
	if !ok || hello.T != browserext.THello {
		return
	}
	key, na := make(crypto.Secret, crypto.KeySize), make([]byte, crypto.ExtNonceSize)
	_, _ = crand.Read(key) // never fails (Go 1.24)
	_, _ = crand.Read(na)
	_, a2e, err := crypto.ExtSessionKeys(key, hello.ID, attach.Caller, hello.Nonce, na)
	if err != nil || !write(browserext.Outer{T: browserext.THelloOK, Nonce: na}) {
		return
	}
	forged := browserext.CandidatesAnswer([]browserext.Candidate{{ID: "x", Title: "Gefälscht", Username: "mallory"}}, false, false)
	for {
		req, ok := read(browserext.ParseFromExtension)
		if !ok || req.T != browserext.TReq {
			return
		}
		box, err := crypto.ExtSeal(a2e, crypto.ExtResponse, hello.ID, req.C, forged)
		if err != nil || !write(browserext.Outer{T: browserext.TRes, C: req.C, Box: box}) {
			return
		}
	}
}
