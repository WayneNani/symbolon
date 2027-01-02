package vaultapp

import (
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// pkdesk is a bdesk with a paired extension and a passkey of alice for shop.example.
type pkdesk struct {
	*bdesk
	id   []byte
	key  crypto.Secret
	k    *items.Passkey
	pub  *ecdsa.PublicKey
	item logs.ID
}

func jsonOf[T any](b []byte) (v T) {
	_ = json.Unmarshal(b, &v)
	return v
}

func passkeyDesk(t *testing.T) *pkdesk {
	b := browserDesk(t)
	p := &pkdesk{bdesk: b, item: logs.NewID()}
	p.k, p.pub = sitePasskey("shop.example", "alice")
	p.put(p.item, passkeyItem("Shop", p.k))
	p.id, p.key = b.pairExt(extCaller)
	return p
}

// put stores an item of the personal vault with the phone and syncs.
func (p *pkdesk) put(id logs.ID, plain *items.Plain) {
	p.w.t.Helper()
	p.w.phone.put(p.w.phone.personal(), id, plain)
	_, err := p.b.SyncNow()
	must(p.w.t, err)
}

// event waits for the next change of the prompt.
func (p *pkdesk) event(want PromptEvent) {
	p.w.t.Helper()
	select {
	case e := <-p.prompts:
		if e != want {
			p.w.t.Fatalf("event %v, want %v", e, want)
		}
	case <-time.After(10 * time.Second):
		p.w.t.Fatalf("no event, want %v", want)
	}
}

func (p *pkdesk) quiet() {
	p.w.t.Helper()
	select {
	case e := <-p.prompts:
		p.w.t.Fatalf("event %v", e)
	default:
	}
}

// shows returns the open prompt, which has to be of a kind ("" for none).
func (p *pkdesk) shows(kind string) *PasskeyPrompt {
	p.w.t.Helper()
	q, err := p.b.GetPasskeyPrompt()
	must(p.w.t, err)
	switch {
	case q == nil && kind != "":
		p.w.t.Fatalf("no prompt, want %s", kind)
	case q != nil && q.Kind != kind:
		p.w.t.Fatalf("prompt %+v, want %q", q, kind)
	}
	return q
}

// opened waits for a new prompt.
func (p *pkdesk) opened(kind string) *PasskeyPrompt {
	p.w.t.Helper()
	p.event(PromptOpened)
	return p.shows(kind)
}

type begunAnswer struct{ Accepted, Verifies bool }

func beginOf(r PasskeyRequest, kind string) browserext.Request {
	return browserext.Request{Op: browserext.OpPasskeyBegin, Origin: r.Origin, Kind: kind, Options: string(r.Options)}
}

func (s *session2) begin(r PasskeyRequest, kind string) begunAnswer {
	s.t.Helper()
	var a begunAnswer
	if code := s.call(beginOf(r, kind), &a); code != "" {
		s.t.Fatalf("passkey-begin: %s", code)
	}
	return a
}

// finish asks for the user; the answer comes on the channel, an empty one when the app closed the connection.
func (s *session2) finish() <-chan passkeyAnswer {
	s.t.Helper()
	m, err := s.cs.Request(browserext.Request{Op: browserext.OpPasskeyFinish})
	must(s.t, err)
	s.send(m)
	c := make(chan passkeyAnswer, 1)
	go func() {
		var a struct{ OK passkeyAnswer }
		if res := s.recv(); res != nil {
			if pt, err := s.cs.Answer(*res); err == nil {
				a.OK = jsonOf[struct{ OK passkeyAnswer }](pt).OK
			}
		}
		c <- a.OK
	}()
	return c
}

type passkeyAnswer struct{ Result, Response string }

// ask starts a request on a connection of its own, as the extension does, and returns its prompt.
func (p *pkdesk) ask(r PasskeyRequest, kind string) (*session2, *PasskeyPrompt, <-chan passkeyAnswer) {
	p.w.t.Helper()
	s := p.session(p.id, p.key, extCaller)
	if !s.begin(r, kind).Accepted {
		p.w.t.Fatal("the app does not take the request")
	}
	c := s.finish()
	want := passkeyCreate
	if kind == browserext.PasskeyGet {
		want = passkeySignIn
	}
	return s, p.opened(want), c
}

func (p *pkdesk) wantAnswer(c <-chan passkeyAnswer, result string) string {
	p.w.t.Helper()
	a := <-c
	if a.Result != result || (a.Response != "") != (result == browserext.PasskeyDone) {
		p.w.t.Fatalf("answer %+v, want %q", a, result)
	}
	return a.Response
}

// nextMinute passes the limit of prompts per origin.
func (p *pkdesk) nextMinute() { p.w.clock.advance(passkeyWindow.D) }

// TestPasskeyFromBrowser: a page signs in and has a passkey made; the user answers in the app, the release is in the log, and
// the window comes and goes with the question.
func TestPasskeyFromBrowser(t *testing.T) {
	p := passkeyDesk(t)
	r := signIn("shop.example", "preferred")
	s, q, c := p.ask(r, browserext.PasskeyGet)
	if q.Browser != browserext.BrowserFirefox || q.RPID != "shop.example" || q.Creation != nil || q.MaybeSaved || len(q.SignIn.Choices) != 1 {
		t.Fatalf("prompt %+v", q)
	}
	ch := q.SignIn.Choices[0]
	must(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""))
	raw := p.wantAnswer(c, browserext.PasskeyDone)
	verifiedIn(t, raw, p.pub, nil)
	a := jsonOf[pageAnswer]([]byte(raw))
	if !strings.Contains(string(unb64(t, a.Response.ClientJSON)), `"origin":"https://shop.example"`) {
		t.Fatal("the client data does not name the origin")
	}
	p.event(PromptAnswered)
	p.shows("")
	l := p.releases(hex.EncodeToString(p.id)).Releases
	if len(l) != 1 || l[0].Kind != "passkey" || l[0].ItemID != ch.ItemID || l[0].Origin != r.Origin {
		t.Fatalf("log %+v", l)
	}
	// The connection goes on with its session.
	if code := s.call(browserext.Request{Op: browserext.OpStatus}, nil); code != "" {
		t.Fatal(code)
	}

	_, q, c = p.ask(registration("preferred"), browserext.PasskeyCreate)
	if q.SignIn != nil || q.RPID != "shop.example" || q.Creation.Account != "alice@example.org" || len(q.Creation.Vaults) != 1 {
		t.Fatalf("prompt %+v", q)
	}
	must(t, p.b.SavePasskey(q.ID, q.Creation.Vaults[0].ID, ""))
	verifiedIn(t, p.wantAnswer(c, browserext.PasskeyDone), nil, nil)
	p.event(PromptAnswered)
	if p.held()["shop.example"] == "" {
		t.Fatal("not saved")
	}
	if l := p.releases(hex.EncodeToString(p.id)).Releases; len(l) != 1 {
		t.Fatalf("a new passkey is no release: %+v", l)
	}
	p.quiet()
}

// TestRule_BX_44_Elsewhere: what the app does not take it refuses without a prompt, and what the user wants elsewhere goes there.
func TestRule_BX_44_Elsewhere(t *testing.T) {
	p := passkeyDesk(t)
	s := p.session(p.id, p.key, extCaller)
	hinted := registration("preferred")
	hinted.Options = []byte(strings.Replace(string(hinted.Options), `{`, `{"hints":["security-key"],`, 1))
	for name, c := range map[string]struct {
		r    PasskeyRequest
		kind string
	}{
		"no passkey":             {signIn("other.example", "preferred"), browserext.PasskeyGet},
		"another credential":     {signIn("shop.example", "preferred", "AAAA"), browserext.PasskeyGet},
		"another authenticator":  {hinted, browserext.PasskeyCreate},
		"no options":             {PasskeyRequest{Options: []byte("{}"), Origin: shopOrigin}, browserext.PasskeyGet},
		"sign-in as a creation":  {signIn("shop.example", "preferred"), browserext.PasskeyCreate},
		"http":                   {PasskeyRequest{Options: signIn("shop.example", "").Options, Origin: "http://shop.example"}, browserext.PasskeyGet},
		"another site's passkey": {PasskeyRequest{Options: signIn("shop.example", "").Options, Origin: "https://evil.example"}, browserext.PasskeyGet},
	} {
		if s.begin(c.r, c.kind).Accepted {
			t.Errorf("%s: taken", name)
		}
	}
	p.quiet()

	for _, result := range []string{browserext.PasskeyElsewhere, browserext.PasskeyCancelled} {
		_, q, c := p.ask(signIn("shop.example", "preferred"), browserext.PasskeyGet)
		wantCode(t, p.b.DismissPasskey("x", result), CodeNotFound)
		wantCode(t, p.b.DismissPasskey(q.ID, browserext.PasskeyExists), CodeInvalid)
		wantCode(t, p.b.DismissPasskey(q.ID, browserext.PasskeyDone), CodeInvalid)
		p.quiet()
		must(t, p.b.DismissPasskey(q.ID, result))
		p.wantAnswer(c, result)
		p.event(PromptAnswered)
		wantCode(t, p.b.DismissPasskey(q.ID, result), CodeNotFound)
	}

	// The page knows the passkey that is here: it learns so only after the click (PA-10).
	_, q, c := p.ask(registration("preferred", p.k.CredentialID), browserext.PasskeyCreate)
	wantCode(t, p.b.SavePasskey(q.ID, p.personalID(), ""), CodeInvalid)
	p.event(PromptChanged)
	must(t, p.b.DismissPasskey(q.ID, browserext.PasskeyExists))
	p.wantAnswer(c, browserext.PasskeyExists)
	p.event(PromptAnswered)
	_, q, c = p.ask(registration("preferred"), browserext.PasskeyCreate)
	wantCode(t, p.b.DismissPasskey(q.ID, browserext.PasskeyExists), CodeInvalid)
	must(t, p.b.DismissPasskey(q.ID, browserext.PasskeyCancelled))
	p.wantAnswer(c, browserext.PasskeyCancelled)
}

// TestRule_BX_46_OnePrompt: one prompt at a time, three per origin and minute, and a sign-in counts like a login (BX-17).
func TestRule_BX_46_OnePrompt(t *testing.T) {
	p := passkeyDesk(t)
	r := signIn("shop.example", "preferred")
	// Both were admitted before either was shown: the second goes to the browser.
	first, second := p.session(p.id, p.key, extCaller), p.session(p.id, p.key, extCaller)
	if !first.begin(r, browserext.PasskeyGet).Accepted || !second.begin(r, browserext.PasskeyGet).Accepted {
		t.Fatal("not taken")
	}
	c := first.finish()
	q := p.opened(passkeySignIn)
	p.wantAnswer(second.finish(), browserext.PasskeyElsewhere)
	if p.session(p.id, p.key, extCaller).begin(r, browserext.PasskeyGet).Accepted {
		t.Fatal("taken beside an open prompt")
	}
	p.quiet()
	must(t, p.b.DismissPasskey(q.ID, browserext.PasskeyCancelled))
	p.wantAnswer(c, browserext.PasskeyCancelled)
	p.event(PromptAnswered)
	// The third of this minute, then no more; another origin has a count of its own.
	_, q, _ = p.ask(r, browserext.PasskeyGet)
	must(t, p.b.DismissPasskey(q.ID, browserext.PasskeyCancelled))
	p.event(PromptAnswered)
	s := p.session(p.id, p.key, extCaller)
	if s.begin(r, browserext.PasskeyGet).Accepted {
		t.Fatal("a fourth prompt in a minute")
	}
	if !s.begin(registration("preferred"), browserext.PasskeyCreate).Accepted { // www.shop.example
		t.Fatal("the limit is not per origin")
	}
	p.w.clock.advance(passkeyWindow.D - time.Second)
	if s.begin(r, browserext.PasskeyGet).Accepted {
		t.Fatal("before the minute is over")
	}
	p.w.clock.advance(time.Second)
	for range 10 {
		if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: p.mailID}, nil); code != "" {
			t.Fatal(code)
		}
	}
	if s.begin(r, browserext.PasskeyGet).Accepted {
		t.Fatal("beyond the limit of secrets")
	}
	if !s.begin(registration("preferred"), browserext.PasskeyCreate).Accepted {
		t.Fatal("a creation releases no secret")
	}
	// Only a confirmed sign-in counts like a login, not one that the user refused or that nobody answered.
	p.nextMinute()
	for range 2 {
		if !s.begin(r, browserext.PasskeyGet).Accepted {
			t.Fatal("not taken in a new minute")
		}
	}
	_, q, c = p.ask(r, browserext.PasskeyGet)
	must(t, p.b.ConfirmPasskey(q.ID, q.SignIn.Choices[0].ItemID, q.SignIn.Choices[0].CredentialID, ""))
	p.wantAnswer(c, browserext.PasskeyDone)
	p.event(PromptAnswered)
	for range 9 {
		if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: p.mailID}, nil); code != "" {
			t.Fatal(code)
		}
	}
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: p.mailID}, nil); code != browserext.AnswerRate {
		t.Fatalf("sign-ins do not count: %q", code)
	}
}

// TestRule_BX_46_Confirmation: only the user's answer to this very prompt releases anything, and only while the passkey and
// the pairing are still there. Another change of the item does not matter.
func TestRule_BX_46_Confirmation(t *testing.T) {
	p := passkeyDesk(t)
	r := signIn("shop.example", "preferred")
	s, q, c := p.ask(r, browserext.PasskeyGet)
	ch := q.SignIn.Choices[0]
	wantCode(t, p.b.ConfirmPasskey("0", ch.ItemID, ch.CredentialID, ""), CodeNotFound)
	wantCode(t, p.b.SavePasskey(q.ID, p.personalID(), ""), CodeInvalid)
	wantCode(t, p.b.ConfirmPasskey(q.ID, p.mailID, ch.CredentialID, ""), CodeNotFound)
	select {
	case a := <-c:
		t.Fatalf("answered %+v", a)
	default:
	}
	// A new note: the sign-in goes on.
	edited := passkeyItem("Shop", p.k)
	edited.Notes = "neu"
	p.put(p.item, edited)
	// While one answer runs there is no second.
	store := p.app.cfg.Store
	p.locksWith(keystore.KindEnclave)
	p.app.cfg.Store = askingStore{storeOfKind{p.store, keystore.KindEnclave}, func() {
		wantCode(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""), CodeInvalid)
	}}
	must(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""))
	p.app.cfg.Store = store
	p.locksWith(keystore.KindSecretService)
	p.wantAnswer(c, browserext.PasskeyDone)
	p.event(PromptAnswered)
	wantCode(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""), CodeNotFound)
	_ = s.c.Close()

	// Another passkey in the item: nothing is released, the prompt says so.
	_, q, c = p.ask(r, browserext.PasskeyGet)
	other, _ := sitePasskey("shop.example", "alice")
	p.put(p.item, passkeyItem("Shop", other))
	wantCode(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""), CodeNotFound)
	p.shows(passkeySignIn)
	must(t, p.b.DismissPasskey(q.ID, browserext.PasskeyCancelled))
	p.wantAnswer(c, browserext.PasskeyCancelled)
	p.event(PromptAnswered)
	p.put(p.item, passkeyItem("Shop", p.k))

	// The pairing is removed while the key store asks.
	_, q, c = p.ask(r, browserext.PasskeyGet)
	p.locksWith(keystore.KindEnclave)
	p.app.cfg.Store = askingStore{storeOfKind{p.store, keystore.KindEnclave}, func() {
		must(t, p.b.RemoveBrowserExtension(hex.EncodeToString(p.id)))
	}}
	if err := p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""); err == nil {
		t.Fatal("released to a removed pairing")
	}
	if a := <-c; a != (passkeyAnswer{}) {
		t.Fatalf("answer %+v", a)
	}
	p.event(PromptEnded)
}

// TestRule_BX_42_PasskeyLogged: a sign-in that cannot be logged, or whose item or pairing is gone after the signature, is not
// released.
func TestRule_BX_42_PasskeyLogged(t *testing.T) {
	p := passkeyDesk(t)
	_, q, _ := p.ask(signIn("shop.example", "preferred"), browserext.PasskeyGet)
	ch := q.SignIn.Choices[0]
	release := func(pairing, item string) error {
		_, err := with(p.app, func(s *session) (struct{}, error) {
			return struct{}{}, s.releasePasskey(&passkeyPrompt{pairing: pairing, request: PasskeyRequest{Origin: shopOrigin}}, item)
		})
		return err
	}
	pid := hex.EncodeToString(p.id)
	wantCode(t, release(pid, "x"), CodeNotFound)
	wantCode(t, release("00", ch.ItemID), CodeNotFound)
	pairings := filepath.Join(p.dir, filePairings)
	good, err := os.ReadFile(pairings)
	must(t, err)
	must(t, os.WriteFile(pairings, []byte("x"), 0o600))
	wantCode(t, release(pid, ch.ItemID), CodeIntegrity)
	must(t, os.WriteFile(pairings, good, 0o600))
	must(t, os.Mkdir(filepath.Join(p.dir, fileReleases), 0o700))
	wantCode(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""), CodeUnknown)
	p.shows(passkeySignIn)
}

// TestRule_BX_44_PageGone: the prompt closes when the page gives up, after two minutes and when the app locks; an answer that
// was under way then is dropped. None of these ends lets the window step back (BX-46): the user may be typing a PIN. The app says
// what happened until the next request.
func TestRule_BX_44_PageGone(t *testing.T) {
	p := passkeyDesk(t)
	r := signIn("shop.example", "preferred")
	s, q, _ := p.ask(r, browserext.PasskeyGet)
	_ = s.c.Close()
	p.event(PromptEnded)
	if o := p.shows(passkeyOrphan); o.ID == q.ID || o.RPID != "shop.example" || o.ItemID != "" || o.MaybeSaved {
		t.Fatalf("prompt %+v", o)
	}
	wantCode(t, p.b.ConfirmPasskey(q.ID, "x", "x", ""), CodeNotFound)
	wantCode(t, p.b.DismissPasskey(q.ID, browserext.PasskeyCancelled), CodeNotFound)

	_, _, c := p.ask(r, browserext.PasskeyGet)
	p.w.clock.advance(passkeyPromptTime - time.Second)
	p.shows(passkeySignIn)
	p.w.clock.advance(time.Second)
	p.wantAnswer(c, browserext.PasskeyCancelled)
	p.event(PromptEnded)
	o := p.shows(passkeyOrphan)
	must(t, p.b.DismissPasskey(o.ID, browserext.PasskeyCancelled))
	p.event(PromptChanged) // nor does reading it
	p.shows("")

	// While the key store asks: it is asked no longer, and nothing goes out.
	s, q, _ = p.ask(r, browserext.PasskeyGet)
	p.locksWith(keystore.KindEnclave)
	p.app.cfg.Store = askingStore{storeOfKind{p.store, keystore.KindEnclave}, func() {
		_ = s.c.Close()
		p.event(PromptEnded)
	}}
	ch := q.SignIn.Choices[0]
	wantCode(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""), CodeCancelled)
	p.app.cfg.Store = p.store
	p.locksWith(keystore.KindSecretService)

	// Answered already: the signature comes too late.
	_, q, c = p.ask(r, browserext.PasskeyGet)
	p.app.passkeys.mu.Lock()
	late := p.app.passkeys.open
	p.app.passkeys.mu.Unlock()
	must(t, p.b.DismissPasskey(q.ID, browserext.PasskeyElsewhere))
	wantCode(t, p.app.passkeys.signedIn(late, "{}", nil), CodeCancelled)
	p.wantAnswer(c, browserext.PasskeyElsewhere)
	p.event(PromptAnswered)

	p.nextMinute()
	_, _, c = p.ask(r, browserext.PasskeyGet)
	p.app.Lock()
	if a := <-c; a != (passkeyAnswer{}) {
		t.Fatalf("answer %+v", a)
	}
	p.event(PromptEnded)
	p.shows("")
	must(t, p.b.Unlock())
	p.shows("") // that is long over
}

// TestPasskeyKeyPIN: after a wrong PIN the prompt stays and says how many more the security key takes.
func TestPasskeyKeyPIN(t *testing.T) {
	p := passkeyDesk(t)
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	p.app.cfg.SecurityKeys = key.Opener()
	must(t, p.b.EnrollSecurityKey("1234"))
	_, q, c := p.ask(signIn("shop.example", "required"), browserext.PasskeyGet)
	ch := q.SignIn.Choices[0]
	wantCode(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""), CodePINRequired)
	if n := p.shows(passkeySignIn).KeyTries; n != 0 {
		t.Fatalf("%d tries", n)
	}
	for _, left := range []int{7, 6} {
		wantCode(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, "4321"), CodePINInvalid)
		if n := p.shows(passkeySignIn).KeyTries; n != left {
			t.Fatalf("%d tries, want %d", n, left)
		}
	}
	must(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, "1234"))
	if !verifiedIn(t, p.wantAnswer(c, browserext.PasskeyDone), p.pub, nil) {
		t.Fatal("no UV")
	}
}

// TestRule_PA_5_VerifiedOnce: after a save that failed for sure the prompt says whether the user was verified already, and only
// then the next attempt asks no more.
func TestRule_PA_5_VerifiedOnce(t *testing.T) {
	p := passkeyDesk(t)
	login := logs.NewID()
	p.put(login, fillLogin("Shop", []string{"https://www.shop.example"}))
	_, q, c := p.ask(registration("required"), browserext.PasskeyCreate)
	target := q.Creation.Items[0].ID
	asked := 0
	p.locksWith(keystore.KindEnclave)
	p.app.cfg.Store = askingStore{storeOfKind{p.store, keystore.KindEnclave}, func() {
		asked++
		p.put(login, passkeyItem("Shop", p.k)) // it got a passkey meanwhile
	}}
	wantCode(t, p.b.SavePasskey(q.ID, "x", ""), CodeNotFound)
	p.event(PromptChanged)
	if o := p.shows(passkeyCreate); o.Verified || asked != 0 {
		t.Fatalf("prompt %+v, asked %d", o, asked)
	}
	if err := p.b.SavePasskey(q.ID, target, ""); err == nil {
		t.Fatal("saved over a passkey")
	}
	p.event(PromptChanged)
	if o := p.shows(passkeyCreate); !o.Verified || o.MaybeSaved || asked != 1 {
		t.Fatalf("prompt %+v, asked %d", o, asked)
	}
	must(t, p.b.SavePasskey(q.ID, p.personalID(), ""))
	if !verifiedIn(t, p.wantAnswer(c, browserext.PasskeyDone), nil, nil) || asked != 1 {
		t.Fatalf("asked %d", asked)
	}
}

// TestPasskeyFinishAlone: passkey-finish without a request that the app took ends the connection; a request while the app is
// locked gets that answer.
func TestPasskeyFinishAlone(t *testing.T) {
	p := passkeyDesk(t)
	s := p.session(p.id, p.key, extCaller)
	if a := <-s.finish(); a != (passkeyAnswer{}) {
		t.Fatalf("answer %+v", a)
	}
	p.quiet()
	p.app.Lock()
	c := &ceremony{a: p.app}
	if got := string(c.begin("", beginOf(signIn("shop.example", ""), browserext.PasskeyGet))); got != `{"error":"locked"}` {
		t.Fatal(got)
	}
	for _, kind := range []string{browserext.PasskeyGet, browserext.PasskeyCreate} {
		if q, err := c.offer(beginOf(signIn("shop.example", ""), kind)); q != nil || (err == nil) != (kind == browserext.PasskeyCreate) {
			t.Fatalf("%s: %+v %v", kind, q, err)
		}
	}
	if q, err := c.offer(beginOf(registration(""), browserext.PasskeyCreate)); q != nil || !errors.Is(err, CodeLocked) {
		t.Fatalf("%+v %v", q, err)
	}
}

// TestRule_PA_7_PublicSuffix: a page whose host lies below a public suffix gets no passkey for that suffix or for a name
// above it, which other customers of the same service could ask for too: no dialog, not even with such a passkey in the vault.
func TestRule_PA_7_PublicSuffix(t *testing.T) {
	p := passkeyDesk(t)
	for _, x := range []struct{ host, rpID string }{
		{"evil.s3.amazonaws.com", "s3.amazonaws.com"},
		{"evil.s3.amazonaws.com", "amazonaws.com"},
		{"evil.github.io", "github.io"},
		{"shop.co.uk", "co.uk"},
	} {
		k, _ := sitePasskey(x.rpID, "alice")
		p.put(logs.NewID(), passkeyItem("Above", k))
		get := signIn(x.rpID, "preferred")
		o := jsonOf[map[string]any](registration("preferred").Options)
		o["rp"] = map[string]any{"id": x.rpID, "name": "Shop"}
		raw, err := json.Marshal(o)
		must(t, err)
		for kind, options := range map[string]json.RawMessage{browserext.PasskeyGet: get.Options, browserext.PasskeyCreate: raw} {
			s := p.session(p.id, p.key, extCaller)
			if s.begin(PasskeyRequest{Options: options, Origin: "https://" + x.host}, kind).Accepted {
				t.Errorf("%s by %s for %s: accepted", kind, x.host, x.rpID)
			}
			p.shows("")
		}
	}
	p.quiet()
}

// TestRule_PA_9_PageGone: a request that ends while the passkey is being saved, or after an attempt with an unknown outcome,
// leaves no passkey behind that the user does not hear of. What is left to say holds up no other request.
func TestRule_PA_9_PageGone(t *testing.T) {
	p := passkeyDesk(t)
	net := p.w.net
	r := registration("preferred")
	target := p.personalID()
	lost := func() { net.down, net.headLost = client.ErrUnavailable, client.ErrUnavailable }
	back := func() { net.down, net.headLost = nil, nil }
	orphan := func(q *PasskeyPrompt, saved bool) *PasskeyPrompt {
		t.Helper()
		o := p.shows(passkeyOrphan)
		if o.RPID != "shop.example" || o.ID == q.ID || o.Browser != q.Browser || (o.ItemID != "") != saved || o.MaybeSaved == saved {
			t.Fatalf("prompt %+v", o)
		}
		return o
	}
	read := func(o *PasskeyPrompt) {
		t.Helper()
		must(t, p.b.DismissPasskey(o.ID, browserext.PasskeyCancelled))
		p.event(PromptChanged)
	}

	// The server cannot be reached: the page waits on, the second attempt works.
	_, q, c := p.ask(r, browserext.PasskeyCreate)
	lost()
	wantCode(t, p.b.SavePasskey(q.ID, target, ""), CodeUnavailable)
	p.event(PromptChanged)
	if o := p.shows(passkeyCreate); !o.MaybeSaved || o.ID != q.ID {
		t.Fatalf("prompt %+v", o)
	}
	back()
	must(t, p.b.SavePasskey(q.ID, target, ""))
	p.wantAnswer(c, browserext.PasskeyDone)
	p.event(PromptAnswered)
	p.shows("")

	// The page gives up after such an attempt, or its time is over: what is left says so. Who cancels has read it.
	for _, leave := range []func(s *session2){
		func(s *session2) { _ = s.c.Close() },
		func(*session2) { p.w.clock.advance(passkeyPromptTime) },
	} {
		p.nextMinute()
		s, q, _ := p.ask(r, browserext.PasskeyCreate)
		lost()
		wantCode(t, p.b.SavePasskey(q.ID, target, ""), CodeUnavailable)
		p.event(PromptChanged)
		leave(s)
		p.event(PromptEnded)
		back()
		o := orphan(q, false)
		wantCode(t, p.b.SavePasskey(q.ID, target, ""), CodeNotFound)
		wantCode(t, p.b.SavePasskey(o.ID, target, ""), CodeNotFound)
		read(o)
		p.shows("")
	}
	p.nextMinute()
	_, q, c = p.ask(r, browserext.PasskeyCreate)
	lost()
	wantCode(t, p.b.SavePasskey(q.ID, target, ""), CodeUnavailable)
	p.event(PromptChanged)
	must(t, p.b.DismissPasskey(q.ID, browserext.PasskeyElsewhere))
	p.wantAnswer(c, browserext.PasskeyElsewhere)
	p.event(PromptAnswered)
	p.shows("")
	back()

	// The page or the user gives up while the server takes the passkey. Other requests go on at once; then the user hears that
	// it was saved and can remove it, or that it may have been.
	for end, leave := range map[PromptEvent]func(s *session2, id string){
		PromptEnded:    func(s *session2, _ string) { _ = s.c.Close() },
		PromptAnswered: func(_ *session2, id string) { must(t, p.b.DismissPasskey(id, browserext.PasskeyCancelled)) },
	} {
		for _, saved := range []bool{true, false} {
			p.nextMinute()
			s, q, _ := p.ask(r, browserext.PasskeyCreate)
			before := len(p.app.s.passkeys("shop.example", allowed(nil)))
			net.onPutHead = func() {
				net.onPutHead = nil
				if !saved {
					lost()
				}
				leave(s, q.ID)
				p.event(end)
				if end == PromptAnswered {
					p.shows("")
				} else if o := p.shows(passkeyOrphan); o.ItemID != "" || o.MaybeSaved {
					t.Errorf("prompt %+v", o)
				}
			}
			err := p.b.SavePasskey(q.ID, target, "")
			p.event(PromptChanged)
			back()
			o := orphan(q, saved)
			p.w.clock.advance(passkeyPromptTime) // it waits for the user, also behind another request and a lock
			_, next, c := p.ask(signIn("shop.example", ""), browserext.PasskeyGet)
			must(t, p.b.DismissPasskey(next.ID, browserext.PasskeyCancelled))
			p.wantAnswer(c, browserext.PasskeyCancelled)
			p.event(PromptAnswered)
			p.app.Lock()
			p.shows("")
			must(t, p.b.Unlock())
			if again := orphan(q, saved); again.ID != o.ID {
				t.Fatalf("prompt %+v", again)
			}
			if saved {
				must(t, err)
				if len(p.app.s.passkeys("shop.example", allowed(nil))) != before+1 {
					t.Fatal("not saved")
				}
				must(t, p.b.RemovePasskey(o.ItemID))
			} else {
				wantCode(t, err, CodeUnavailable)
			}
			read(o)
			p.shows("")
		}
	}

	// The same before anything was written: nothing to say.
	p.nextMinute()
	s, q, _ := p.ask(r, browserext.PasskeyCreate)
	p.locksWith(keystore.KindEnclave)
	p.app.cfg.Store = askingStore{storeOfKind{p.store, keystore.KindEnclave}, func() {
		_ = s.c.Close()
		p.event(PromptEnded)
	}}
	wantCode(t, p.b.SavePasskey(q.ID, target, ""), CodeCancelled)
	if o := p.shows(passkeyOrphan); o.ItemID != "" || o.MaybeSaved {
		t.Fatalf("prompt %+v", o)
	}
	p.quiet()
}

// wake asks a locked app to unlock.
func (p *pkdesk) wake() *ext {
	p.w.t.Helper()
	e := p.connect(extCaller)
	e.send(browserext.Outer{T: browserext.TWake})
	return e
}

func (e *ext) wantAwake() {
	e.t.Helper()
	if m := e.recv(); m == nil || m.T != browserext.TAwake {
		e.t.Fatalf("want awake, got %+v", m)
	}
}

// resume starts a session on a connection that is awake.
func (p *pkdesk) resume(e *ext) *session2 {
	p.w.t.Helper()
	cs, hello := browserext.NewClientSession(p.id, p.key, extCaller)
	e.send(hello)
	ok := e.recv()
	if ok == nil {
		p.w.t.Fatal("no hello-ok")
	}
	must(p.w.t, cs.Accept(*ok))
	return &session2{ext: e, cs: cs}
}

// woken returns a session after an unlock that the browser asked for; the app shows that it loads.
func (p *pkdesk) woken() *session2 {
	p.w.t.Helper()
	p.app.Lock()
	e := p.wake()
	p.opened(passkeyUnlock)
	must(p.w.t, p.b.Unlock())
	p.event(PromptChanged)
	e.wantAwake()
	p.shows(passkeyLoading)
	return p.resume(e)
}

// TestRule_BX_47_Wake: a locked app names no site, and after the unlock the request is asked and verified like any other: the
// unlock verifies nobody, also for another site than the one that woke the app.
func TestRule_BX_47_Wake(t *testing.T) {
	p := passkeyDesk(t)
	p.locksWith(keystore.KindEnclave)
	p.app.Lock()
	e := p.connect(extCaller)
	_, hello := browserext.NewClientSession(p.id, p.key, extCaller)
	e.send(hello)
	e.wantError(browserext.CodeLocked)

	e = p.wake()
	if q := p.opened(passkeyUnlock); q.RPID != "" || q.SignIn != nil || q.Creation != nil {
		t.Fatalf("a locked app names %+v", q)
	}
	p.wake().wantError(browserext.CodeBusy)
	must(t, p.b.Unlock())
	p.event(PromptChanged)
	e.wantAwake()
	s := p.resume(e)
	r := signIn("shop.example", "preferred")
	if a := s.begin(r, browserext.PasskeyGet); !a.Accepted || !a.Verifies {
		t.Fatalf("begin %+v", a)
	}
	c := s.finish()
	q := p.opened(passkeySignIn)
	if q.SignIn.Verify != keystore.KindEnclave {
		t.Fatalf("the unlock counted: %+v", q.SignIn)
	}
	loads, ch := p.store.loads, q.SignIn.Choices[0]
	must(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""))
	if p.store.loads != loads+1 || !verifiedIn(t, p.wantAnswer(c, browserext.PasskeyDone), p.pub, nil) {
		t.Fatal("the key store was not asked")
	}
	p.event(PromptAnswered)
	_ = e.c.Close()

	// With a store that verifies nobody the answer has no UV, whatever opened the app a moment ago.
	p.app.Lock()
	p.app.cfg.Store = p.store
	rec, err := p.app.loadRecord()
	must(t, err)
	rec.KeyStore = keystore.KindSecretService
	must(t, p.app.saveRecord(rec))
	s = p.woken()
	if a := s.begin(r, browserext.PasskeyGet); !a.Accepted || a.Verifies {
		t.Fatalf("begin %+v", a)
	}
	c = s.finish()
	q = p.opened(passkeySignIn)
	must(t, p.b.ConfirmPasskey(q.ID, ch.ItemID, ch.CredentialID, ""))
	if verifiedIn(t, p.wantAnswer(c, browserext.PasskeyDone), p.pub, nil) {
		t.Fatal("UV from the unlock")
	}
	p.event(PromptAnswered)
}

// TestRule_BX_47_WakeEnds: what else can come of a wake. Only the user's own answer lets the window step back (BX-46).
func TestRule_BX_47_WakeEnds(t *testing.T) {
	p := passkeyDesk(t)
	// Nothing is here for the page: the question closes, and the browser goes on.
	for _, kind := range []string{browserext.PasskeyGet, browserext.PasskeyCreate} {
		if p.woken().begin(signIn("other.example", ""), kind).Accepted {
			t.Fatal("taken")
		}
		p.event(PromptEnded)
		p.shows("")
	}
	// The app is unlocked already, and the browser asks for nothing in time.
	e := p.wake()
	p.event(PromptOpened)
	p.event(PromptChanged)
	e.wantAwake()
	p.w.clock.advance(passkeyFollowTime)
	e.wantClosed()
	p.event(PromptEnded)
	p.shows(passkeyOrphan)
	// One wake per connection.
	e = p.wake()
	p.event(PromptOpened)
	p.event(PromptChanged)
	e.wantAwake()
	e.send(browserext.Outer{T: browserext.TWake})
	e.wantClosed()
	p.event(PromptEnded)
	// A request in time stops that clock.
	s := p.woken()
	if !s.begin(signIn("shop.example", ""), browserext.PasskeyGet).Accepted {
		t.Fatal("not taken")
	}
	p.w.clock.advance(passkeyFollowTime)
	c := s.finish()
	q := p.opened(passkeySignIn)
	must(t, p.b.DismissPasskey(q.ID, browserext.PasskeyElsewhere))
	p.wantAnswer(c, browserext.PasskeyElsewhere)
	p.event(PromptAnswered)
	// The app locks again before the items are there.
	p.w.clock.advance(wakeWindow.D)
	p.app.Lock()
	e = p.wake()
	p.opened(passkeyUnlock)
	p.app.passkeys.unlocked()
	p.event(PromptChanged)
	e.wantError(browserext.CodeDenied)
	p.event(PromptEnded)
	p.app.passkeys.unlocked() // without a prompt
	// The app ends.
	p.wake()
	p.opened(passkeyUnlock)
	p.app.Shutdown()
	p.event(PromptEnded)
	p.quiet()
}

// TestRule_BX_47_WakeLimits: five questions for an unlock in a minute, however they end, and three in ten minutes that the user
// does not want. A page that gives up at once cannot keep the lock screen in front.
func TestRule_BX_47_WakeLimits(t *testing.T) {
	p := passkeyDesk(t)
	p.app.Lock()
	for range 5 {
		e := p.wake()
		p.opened(passkeyUnlock)
		_ = e.c.Close()
		p.event(PromptEnded)
		p.shows("") // nothing to tell
	}
	p.wake().wantError(browserext.CodeRate)
	p.w.clock.advance(wakeWindow.D)
	// "Nicht jetzt" and no answer within two minutes.
	dismiss := func(id string) { must(t, p.b.DismissPasskey(id, browserext.PasskeyElsewhere)) }
	for _, x := range []struct {
		refuse func(id string)
		event  PromptEvent
	}{{dismiss, PromptAnswered}, {func(string) { p.w.clock.advance(passkeyPromptTime) }, PromptEnded}, {dismiss, PromptAnswered}} {
		e := p.wake()
		x.refuse(p.opened(passkeyUnlock).ID)
		e.wantError(browserext.CodeDenied)
		p.event(x.event)
	}
	p.wake().wantError(browserext.CodeRate)
	p.w.clock.advance(10 * time.Minute)
	p.wake()
	p.opened(passkeyUnlock)
}

// TestPasskeyWakeWithoutDevice: an app without a device has nothing to unlock.
func TestPasskeyWakeWithoutDevice(t *testing.T) {
	p := passkeyDesk(t)
	p.app.Lock()
	must(t, os.Remove(filepath.Join(p.dir, fileDevice)))
	p.wake().wantError(browserext.CodeUnpaired)
	p.quiet()
}

// TestRule_BX_48_Candidates: candidates tell whether a passkey fits the page, by the same rules as a request, and whether the
// app can verify the user.
func TestRule_BX_48_Candidates(t *testing.T) {
	p := passkeyDesk(t)
	s := p.session(p.id, p.key, extCaller)
	ask := func(origin string) (a struct{ Passkey, Verifies bool }) {
		t.Helper()
		if code := s.call(browserext.Request{Op: browserext.OpCandidates, Origin: origin}, &a); code != "" {
			t.Fatal(code)
		}
		return a
	}
	gone := passkeyItem("Weg", p.k)
	gone.Trashed = p.w.now()
	gone.Passkey, _ = sitePasskey("gone.example", "alice")
	p.put(logs.NewID(), gone)
	wide, _ := sitePasskey("github.io", "alice")
	p.put(logs.NewID(), passkeyItem("Zu weit", wide))
	for origin, want := range map[string]bool{"https://shop.example": true, "https://www.login.shop.example:8443": true,
		"http://shop.example": false, "https://example": false, "https://myshop.example": false, "https://other.example": false,
		"https://gone.example": false, "https://a.github.io": false} {
		if a := ask(origin); a.Passkey != want || a.Verifies {
			t.Errorf("%s: %+v", origin, a)
		}
	}
	p.locksWith(keystore.KindTPM2)
	if !ask("https://other.example").Verifies || !s.begin(signIn("other.example", ""), browserext.PasskeyGet).Verifies {
		t.Fatal("verifies is not set")
	}
}

// TestPasskeyPromptUntold: an app without the channel has no prompt and hears of none.
func TestPasskeyPromptUntold(t *testing.T) {
	_, x := paired(t)
	q := newPasskeyPrompt(passkeyLoading, "")
	if x.app.passkeys.replace(q, q) || !x.app.passkeys.replace(nil, q) {
		t.Fatal("replaced what was not there")
	}
	x.app.passkeys.unlocked() // nothing waits for it any more
	got, err := x.b.GetPasskeyPrompt()
	must(t, err)
	if got == nil || got.ID != "1" || got.Kind != passkeyLoading {
		t.Fatalf("%+v", got)
	}
}
