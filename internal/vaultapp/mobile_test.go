package vaultapp

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
)

// TestMobileAttachments: attachments through files the platform opened, with the rules of the desktop app; the
// files are closed in every case and a failed download writes nothing into the target.
func TestMobileAttachments(t *testing.T) {
	_, x := paired(t)
	m := NewMobile(x.app)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	id := list[0].ID
	dir := t.TempDir()
	data := bytes.Repeat([]byte("pdf"), 1000)
	open := func(content []byte) *os.File {
		t.Helper()
		p := filepath.Join(dir, "src")
		must(t, os.WriteFile(p, content, 0o600))
		f, err := os.Open(p)
		must(t, err)
		return f
	}
	closed := func(f *os.File) {
		t.Helper()
		if _, err := f.Stat(); err == nil {
			t.Fatal("file left open")
		}
	}
	f := open(data)
	a, err := m.AddAttachmentFile(id, f, "Ordner/rechnung.pdf")
	must(t, err)
	closed(f)
	if a.Name != "rechnung.pdf" || a.MediaType != "application/pdf" || a.Size != uint64(len(data)) {
		t.Fatalf("%+v", a)
	}
	for _, name := range []string{"", "/", "."} {
		f = open(data)
		_, err = m.AddAttachmentFile(id, f, name)
		wantCode(t, err, CodeInvalid)
		closed(f)
	}
	f = open(data)
	_, err = m.AddAttachmentFile(logs.NewID().String(), f, "x")
	wantCode(t, err, CodeNotFound)
	closed(f)
	// Not a regular file (a pipe of a document provider).
	r, w, err := os.Pipe()
	must(t, err)
	_ = w.Close()
	_, err = m.AddAttachmentFile(id, r, "pipe.txt")
	wantCode(t, err, CodeInvalid)
	closed(r)
	// Saving: verified into a temporary file, then copied.
	out := filepath.Join(dir, "out.pdf")
	g, err := os.Create(out)
	must(t, err)
	must(t, m.SaveAttachmentFile(id, a.ID, g))
	closed(g)
	got, err := os.ReadFile(out)
	must(t, err)
	if !bytes.Equal(got, data) {
		t.Fatal("saved file differs")
	}
	// A withheld chunk writes nothing into the target and leaves no temporary file.
	x.w.net.failAt = x.w.net.calls + 1
	g, err = os.Create(filepath.Join(dir, "second.pdf"))
	must(t, err)
	wantCode(t, m.SaveAttachmentFile(id, a.ID, g), CodeUnknown)
	closed(g)
	if st, _ := os.Stat(filepath.Join(dir, "second.pdf")); st.Size() != 0 {
		t.Fatal("partial download written")
	}
	if left, _ := filepath.Glob(filepath.Join(x.dir, ".symbolon-download-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	g, err = os.Create(filepath.Join(dir, "third.pdf"))
	must(t, err)
	wantCode(t, m.SaveAttachmentFile(id, "zz", g), CodeNotFound)
	closed(g)
	// A target that cannot be written.
	ro, err := os.Open(out)
	must(t, err)
	wantCode(t, m.SaveAttachmentFile(id, a.ID, ro), CodeUnknown)
	// A file closed already reports its close error.
	h, err := os.Create(filepath.Join(dir, "fourth.pdf"))
	must(t, err)
	_ = h.Close()
	wantCode(t, m.SaveAttachmentFile(id, a.ID, h), CodeUnknown)
	// The temporary file cannot be created.
	saved := x.app.cfg.Dir
	x.app.cfg.Dir = filepath.Join(dir, "missing")
	g, err = os.Create(filepath.Join(dir, "fifth.pdf"))
	must(t, err)
	wantCode(t, m.SaveAttachmentFile(id, a.ID, g), CodeUnknown)
	x.app.cfg.Dir = saved
	// TOTP items take no attachments; locked, nothing is read.
	totp, err := x.b.CreateItem(list[0].VaultID, ItemDraft{Type: "totp", Title: "2FA", TotpSecret: ptr("JBSWY3DPEHPK3PXP")})
	must(t, err)
	f = open(data)
	_, err = m.AddAttachmentFile(totp, f, "x.txt")
	wantCode(t, err, CodeInvalid)
	x.app.Lock()
	f = open(data)
	_, err = m.AddAttachmentFile(id, f, "x.txt")
	wantCode(t, err, CodeLocked)
	closed(f)
}

// lockingTransport locks and unlocks the app before the request it passes on: a lock during a network step.
type lockingTransport struct {
	x    *desk
	next http.RoundTripper
	on   bool
}

func (l *lockingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if l.on {
		l.on = false
		l.x.app.Lock()
		must(l.x.w.t, l.x.b.Unlock())
	}
	return l.next.RoundTrip(r)
}

// TestMobileIdPLockDuringRequest: a lock while the IdP is asked discards the login (its token would be presented
// in a session that is gone).
func TestMobileIdPLockDuringRequest(t *testing.T) {
	tm := newIdPTeam(t)
	x := tm.x
	m := NewMobile(x.app)
	lt := &lockingTransport{x: x, next: tm.p.Client().Transport, on: true}
	c := tm.p.Client()
	c.Transport = lt
	x.app.cfg.IdP.HTTP = c
	_, err := m.StartIdPLogin(tm.org.String(), mobileRedirect)
	wantCode(t, err, CodeLocked)
	auth, err := m.StartIdPLogin(tm.org.String(), mobileRedirect)
	must(t, err)
	back, err := tm.p.Authorize(context.Background(), auth)
	must(t, err)
	lt.on = true // the token request
	_, err = m.FinishIdPLogin(back)
	wantCode(t, err, CodeLocked)
	if tm.hasRunbook() {
		t.Fatal("org vault open")
	}
}

// mobileRedirect is the claimed redirect URI of the app in the tests.
const mobileRedirect = "https://symbolon.example.org/idp-callback"

// TestMobileIdPLogin: the login with a claimed https redirect (spec/24 IP-8b): the org vault stays refused until a
// callback of the waiting login arrives; callbacks of other apps leave the login waiting; every error path keeps the
// vault refused.
func TestMobileIdPLogin(t *testing.T) {
	tm := newIdPTeam(t)
	x := tm.x
	m := NewMobile(x.app)
	ctx := context.Background()
	orgs, err := m.ListIdPOrgs()
	must(t, err)
	if len(orgs) != 1 {
		t.Fatalf("%+v", orgs)
	}
	_, err = m.FinishIdPLogin(mobileRedirect + "?code=x&state=y")
	wantCode(t, err, CodeNotFound) // no login waits
	_, err = m.StartIdPLogin(tm.org.String(), "http://127.0.0.1:1/callback")
	wantCode(t, err, CodeIntegrity) // not a claimed https redirect
	_, err = m.StartIdPLogin(tm.two.String(), mobileRedirect)
	wantCode(t, err, CodeInvalid) // no IdP policy
	auth, err := m.StartIdPLogin(tm.org.String(), mobileRedirect)
	must(t, err)
	back, err := tm.p.Authorize(ctx, auth)
	must(t, err)
	u, err := url.Parse(back)
	must(t, err)
	if u.Query().Get("state") == "" {
		t.Fatal(back)
	}
	for _, cb := range []string{
		mobileRedirect + "?code=x&state=forged",
		mobileRedirect + "?error=access_denied",
		strings.Replace(back, "symbolon.example.org", "evil.example.org", 1),
		back + "#f",
	} {
		_, err = m.FinishIdPLogin(cb)
		wantCode(t, err, CodeIntegrity)
	}
	if tm.hasRunbook() {
		t.Fatal("org vault open before the login")
	}
	res, err := m.FinishIdPLogin(back)
	must(t, err)
	if !res.Enforced || res.ValidUntil == "" {
		t.Fatalf("%+v", res)
	}
	if !tm.hasRunbook() {
		t.Fatal("org vault still refused after the login")
	}
	// The login is used: the same callback again finds nothing waiting.
	_, err = m.FinishIdPLogin(back)
	wantCode(t, err, CodeNotFound)

	// The IdP's error with the login's state ends it.
	tm.p.Deny = true
	auth, err = m.StartIdPLogin(tm.org.String(), mobileRedirect)
	must(t, err)
	back, err = tm.p.Authorize(ctx, auth)
	must(t, err)
	_, err = m.FinishIdPLogin(back)
	wantCode(t, err, CodeCancelled)
	_, err = m.FinishIdPLogin(back)
	wantCode(t, err, CodeNotFound)
	tm.p.Deny = false

	// Expired: after the timeout the callback finds the login gone.
	auth, err = m.StartIdPLogin(tm.org.String(), mobileRedirect)
	must(t, err)
	back, err = tm.p.Authorize(ctx, auth)
	must(t, err)
	tm.w.clock.advance(x.app.cfg.IdP.Timeout + time.Second) // the configured wait; the idle lock is later
	_, err = m.FinishIdPLogin(back)
	wantCode(t, err, CodeCancelled)

	// Cancelled; a new start replaces a waiting login.
	auth, err = m.StartIdPLogin(tm.org.String(), mobileRedirect)
	must(t, err)
	first, err := tm.p.Authorize(ctx, auth)
	must(t, err)
	must(t, m.CancelIdPLogin())
	_, err = m.FinishIdPLogin(first)
	wantCode(t, err, CodeNotFound)
	auth, err = m.StartIdPLogin(tm.org.String(), mobileRedirect)
	must(t, err)
	first, err = tm.p.Authorize(ctx, auth)
	must(t, err)
	auth, err = m.StartIdPLogin(tm.org.String(), mobileRedirect)
	must(t, err)
	_, err = m.FinishIdPLogin(first)
	wantCode(t, err, CodeIntegrity) // the replaced login's state
	second, err := tm.p.Authorize(ctx, auth)
	must(t, err)

	// A token that fails the client's check (another subject is fine; a missing group is not).
	tm.p.Groups = nil
	_, err = m.FinishIdPLogin(second)
	wantCode(t, err, CodeIntegrity)
	tm.p.Groups = []string{"team"}

	// A lock drops the waiting login.
	auth, err = m.StartIdPLogin(tm.org.String(), mobileRedirect)
	must(t, err)
	back, err = tm.p.Authorize(ctx, auth)
	must(t, err)
	x.app.Lock()
	_, err = m.FinishIdPLogin(back)
	wantCode(t, err, CodeLocked)
	must(t, x.b.Unlock())
	_, err = m.FinishIdPLogin(back)
	wantCode(t, err, CodeNotFound)
	x.app.Lock()
	_, err = m.StartIdPLogin(tm.org.String(), mobileRedirect)
	wantCode(t, err, CodeLocked)
	must(t, m.CancelIdPLogin())
}
