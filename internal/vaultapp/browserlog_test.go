package vaultapp

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

func (b *bdesk) releases(pid string) BrowserReleaseLog {
	b.w.t.Helper()
	l, err := b.b.ListBrowserReleases(pid)
	must(b.w.t, err)
	return l
}

// TestBrowserReleaseLog: every login and TOTP code a pairing receives is logged before it is sent (spec/14 BX-42),
// a log that cannot be written releases nothing, and a damaged log starts again with its time.
func TestBrowserReleaseLog(t *testing.T) {
	b := browserDesk(t)
	id, key := b.pairExt(extCaller)
	pid := hex.EncodeToString(id)
	if l := b.releases(pid); l.Since != nil || len(l.Releases) != 0 {
		t.Fatalf("%+v", l)
	}
	s := b.session(id, key, extCaller)
	var c candidates
	if code := s.call(browserext.Request{Op: browserext.OpCandidates, Origin: mailOrigin}, &c); code != "" {
		t.Fatal(code)
	}
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: b.mailID}, nil); code != "" {
		t.Fatal(code)
	}
	if code := s.call(browserext.Request{Op: browserext.OpTOTP, Origin: mailOrigin, ID: c.Items[0].ID}, nil); code != "" {
		t.Fatal(code)
	}
	// a refused request is no release
	if code := s.call(browserext.Request{Op: browserext.OpTOTP, Origin: mailOrigin, ID: b.mailID}, nil); code != "not-found" {
		t.Fatal(code)
	}
	l := b.releases(pid)
	if l.Since != nil || len(l.Releases) != 2 || l.Releases[0].Kind != "totp" || l.Releases[0].Title != "Code" ||
		l.Releases[1].Kind != "login" || l.Releases[1].ItemID != b.mailID || l.Releases[1].Origin != mailOrigin ||
		l.Releases[1].Title != "Mail" || l.Releases[1].At == "" {
		t.Fatalf("%+v", l)
	}
	// unknown pairings
	_, err := b.b.ListBrowserReleases("zz")
	wantCode(t, err, CodeNotFound)
	_, err = b.b.ListBrowserReleases(hex.EncodeToString(make([]byte, 16)))
	wantCode(t, err, CodeNotFound)

	// a log that cannot be written: nothing is released
	path := filepath.Join(b.dir, fileReleases)
	must(t, os.Remove(path))
	must(t, os.Mkdir(path, 0o700))
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: b.mailID}, nil); code != "unavailable" {
		t.Fatal(code)
	}
	if l := b.releases(pid); l.Since == nil || len(l.Releases) != 0 {
		t.Fatalf("%+v", l)
	}
	must(t, os.Remove(path))

	// a damaged log: replaced, with the time of the replacement
	must(t, os.WriteFile(path, []byte("garbage"), 0o600))
	if l := b.releases(pid); l.Since == nil {
		t.Fatalf("%+v", l)
	}
	if code := s.call(browserext.Request{Op: browserext.OpLogin, Origin: mailOrigin, ID: b.mailID}, nil); code != "" {
		t.Fatal(code)
	}
	if l := b.releases(pid); l.Since == nil || len(l.Releases) != 1 {
		t.Fatalf("%+v", l)
	}

	// removing the pairing removes its records
	must(t, b.b.RemoveBrowserExtension(pid))
	b.app.mu.Lock()
	left := b.app.s.loadReleases()
	b.app.mu.Unlock()
	if len(left.Releases) != 0 {
		t.Fatalf("%+v", left)
	}
}

func TestBrowserReleaseLogBounds(t *testing.T) {
	b := browserDesk(t)
	id, _ := b.pairExt(extCaller)
	other, _ := b.pairExt(extCaller)
	pid := hex.EncodeToString(id)
	b.app.mu.Lock()
	s := b.app.s
	e, err := s.item(b.mailID)
	must(t, err)
	now := b.w.clock.Now()
	must(t, s.logRelease(hex.EncodeToString(other), e, mailOrigin, "login", now))
	for range maxReleases + 5 {
		must(t, s.logRelease(pid, e, mailOrigin, "login", now))
	}
	l := s.loadReleases()
	b.app.mu.Unlock()
	if len(l.Releases) != maxReleases+1 {
		t.Fatal(len(l.Releases))
	}
	if got := b.releases(hex.EncodeToString(other)); len(got.Releases) != 1 {
		t.Fatal(len(got.Releases))
	}
	// a removed pairing without records leaves the log as it is
	b.app.mu.Lock()
	must(t, s.dropReleases(make([]byte, 16)))
	b.app.mu.Unlock()

	path := filepath.Join(b.dir, fileReleases)
	seal := func(v any) {
		pt, err := cbor.Marshal(v)
		must(t, err)
		ct, err := crypto.CAEADSeal(s.sk, "client-state", s.releasesAD(), pt)
		must(t, err)
		must(t, os.WriteFile(path, ct, 0o600))
	}
	for name, prepare := range map[string]func(){
		"too large":     func() { must(t, os.WriteFile(path, make([]byte, maxReleasesFile+1), 0o600)) },
		"other version": func() { seal(releaseLog{V: 2, Releases: []releaseRecord{}}) },
		"not a log":     func() { seal("text") },
	} {
		prepare()
		if l := b.releases(pid); l.Since == nil || len(l.Releases) != 0 {
			t.Fatalf("%s: %+v", name, l)
		}
	}
	// a pairing file that does not open
	must(t, os.WriteFile(filepath.Join(b.dir, filePairings), []byte("x"), 0o600))
	_, err = b.b.ListBrowserReleases(pid)
	wantCode(t, err, CodeIntegrity)
}
