package vaultapp

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestStoppedVaultReleasesNothing (04 HD-11, OI-308): from a vault whose changes contradict its log no item goes to
// anything outside the app, also not one that is not in doubt, and also after a restart without the server. The app itself
// still shows and copies all of them.
func TestStoppedVaultReleasesNothing(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.app.cfg.AutoType = &fakeTyper{}
	x.pair()
	must(t, x.b.SetAutoTypeEnabled(true))
	must(t, x.b.SetSettings(Settings{IdleLockMinutes: 60, ClipboardSeconds: 30}))
	put := func(p *items.Plain) string {
		id := logs.NewID()
		f.bob.put(f.shared, id, p)
		return itemID(key{vault: f.shared, item: id})
	}
	login := put(&items.Plain{Type: items.TypeLogin, Title: "WLAN", URLs: []string{"https://wlan.example.org"},
		Fields: []items.Field{{Kind: items.KindUsername, Value: "alice"}, {Kind: items.KindPassword, Value: "geheim"}},
		TOTP:   &items.TOTP{Secret: []byte("12345678901234567890")}})
	var keys []string
	for _, title := range []string{"immer", "einmal"} {
		k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
		must(t, err)
		keys = append(keys, put(sshPlain(title, k)))
	}
	_, err := x.b.SyncNow()
	must(t, err)
	must(t, x.b.SetSshKey(keys[0], SSHKeySettings{Load: loadAlways}))
	must(t, x.b.SetSshKey(keys[1], SSHKeySettings{Load: loadOnce}))
	agent := x.dial()

	tg := target(t, "https://wlan.example.org", "")
	fill := NewAutofill(x.app)
	secret := func(op string) error {
		_, err := x.app.s.browserSecret("p", browserext.Request{Op: op, Origin: "https://wlan.example.org", Target: tg, ID: login},
			f.clock.Now())
		return err
	}
	offered := func() [5]int {
		t.Helper()
		cs, err := fill.Candidates(tg)
		must(t, err)
		return [5]int{len(cs), len(x.app.s.browserCandidates(tg)), agent.identities(), len(x.app.s.iconHosts()),
			len(slices.DeleteFunc(x.app.s.sorted(), x.app.s.noBreachCheck))}
	}
	all := len(x.app.s.entries)
	if got := offered(); got != [5]int{1, 1, 2, 1, all} {
		t.Fatalf("before: %v of %d", got, all)
	}
	_, err = fill.Login(login, tg)
	must(t, err)
	must(t, secret(browserext.OpLogin))
	must(t, secret(browserext.OpTOTP))
	_, err = x.b.AutoType(login)
	must(t, err)
	link := ShareLinkDraft{FieldIDs: []string{x.detail(login).Fields[1].ID}, ExpiresHours: 1, MaxViews: 1}
	_, err = x.b.CreateShareLink(login, link)
	must(t, err)

	f.contradicts(x, "Neu")
	_, err = x.b.SyncNow()
	must(t, err)
	check := func(when string) {
		t.Helper()
		if len(alertsOf(t, x, alertContradiction)) != 1 {
			t.Fatalf("%s: not stopped", when)
		}
		inShared := len(f.sharedItems(x))
		if got := offered(); got != [5]int{0, 0, 0, 0, len(x.app.s.entries) - inShared} {
			t.Errorf("%s: %v of %d, %d shared", when, got, len(x.app.s.entries), inShared)
		}
		_, err := fill.Login(login, tg)
		wantCode(t, err, CodeNotFound)
		wantCode(t, secret(browserext.OpLogin), CodeNotFound)
		wantCode(t, secret(browserext.OpTOTP), CodeNotFound)
		_, err = x.app.s.browserWrite(f.ctx, browserext.Request{Op: browserext.OpUpdate, Target: tg, ID: login, Password: "p"})
		wantCode(t, err, CodeNotFound)
		_, err = x.b.AutoType(login)
		wantCode(t, err, CodeVaultStopped)
		wantCode(t, x.b.SetSshKey(keys[0], SSHKeySettings{Load: loadAlways}), CodeVaultStopped)
		wantCode(t, x.b.SetSshKey(keys[1], SSHKeySettings{Load: loadOnce}), CodeVaultStopped)
		_, err = x.b.SetUpSshGitSigning(keys[1], "")
		wantCode(t, err, CodeVaultStopped)
		_, err = x.b.SaveSshKey(keys[1], "")
		wantCode(t, err, CodeVaultStopped)
		if out, left := x.app.s.exporting([]string{f.shared.String()}); len(out.Vaults) != 0 || len(left) != 1 {
			t.Errorf("%s: exported %v, left %v", when, out.Vaults, left)
		}
		if slices.Contains(x.app.s.agentVaults(), f.shared) {
			t.Errorf("%s: agents are served", when)
		}
		_, err = x.b.GetAgentChoices(f.shared.String())
		wantCode(t, err, CodeNotFound)
		// The user still reads and copies in the app.
		if _, err := x.b.CopyField(login, x.detail(login).Fields[1].ID); err != nil || x.clip.get() != "geheim" {
			t.Errorf("%s: copy %v", when, err)
		}
	}
	check("after the sync")
	_, err = x.b.CreateShareLink(login, link)
	wantCode(t, err, CodeVaultStopped)
	must(t, x.b.SetSshKey(keys[1], SSHKeySettings{Load: loadOff})) // taking a key away is always possible

	x.app.Lock()
	f.net.signInErr = client.ErrUnavailable
	must(t, x.b.Unlock())
	if x.app.s.local == nil {
		t.Fatal("setup: online")
	}
	check("offline after a restart")
}

// TestReleasePaths: every file that reads the index of items or looks an item up is known here. A new one decides whether
// it gives items to something outside the app: then it uses releasable, releasableItem or releasableKey (stopped.go).
func TestReleasePaths(t *testing.T) {
	inApp := []string{ // shows, edits or copies items inside the app
		"agents.go",     /* the titles in the list of agents */
		"agentsetup.go", /* the titles and fields an agent may be allowed to ask for */
		"attachments.go", "autotype.go" /* the sequence of an item; the run uses releasableItem */, "bindings.go",
		"brokers.go",             /* the rules of a broker */
		"devices.go", "early.go", /* the view during an operation: read like the session it was taken from */
		"favorites.go", /* the ids of the favourites */
		"history.go", "imports.go", "items.go", "restore.go", "session.go", "settings.go",
		"signin.go",   /* the logins of a place and those of a passkey's website */
		"sshagent.go", /* settings of a key */
		"stopped.go",
		"transfer.go", /* devicelayer.MayTransfer keeps items of a stopped vault with the account */
		"write.go",
	}
	reads := regexp.MustCompile(`\bs\.entries\b|\bs\.(item|anyItem|sorted)\(`)
	files, err := filepath.Glob("*.go")
	must(t, err)
	var found []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		must(t, err)
		if reads.Match(b) {
			found = append(found, name)
		}
	}
	if !slices.Equal(found, inApp) {
		t.Fatalf("files that read items: %v, known %v", found, inApp)
	}
}
