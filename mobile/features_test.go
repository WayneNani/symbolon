package mobile

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/idpflow/idptest"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// fd returns a duplicate of the descriptor of f that the call takes over, as the app passes detachFd().
func fd(t *testing.T, f *os.File) int {
	t.Helper()
	d, err := syscall.Dup(int(f.Fd()))
	must(t, err)
	return d
}

// TestAttachments: attach through a descriptor, list with the item, save into a descriptor, remove.
func TestAttachments(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(login("Mail", "https://mail.example.org", "alice", "pw"))
	p := w.phone()
	p.pair()
	l, err := read[[]vaultapp.ItemSummary](p.app.ListItems("all", "", "", ""))
	must(t, err)
	id := l[0].ID
	dir := t.TempDir()
	data := bytes.Repeat([]byte("x"), 3000)
	src := filepath.Join(dir, "a.txt")
	must(t, os.WriteFile(src, data, 0o600))
	f, err := os.Open(src)
	must(t, err)
	defer func() { _ = f.Close() }()
	a, err := read[vaultapp.AttachmentView](p.app.AddAttachment(id, fd(t, f), "Dokument.txt"))
	must(t, err)
	if a.Name != "Dokument.txt" || a.Size != uint64(len(data)) || a.MediaType != "text/plain; charset=utf-8" {
		t.Fatalf("%+v", a)
	}
	_, err = p.app.AddAttachment(id, -1, "x")
	wantCode(t, err, vaultapp.CodeInvalid)
	_, err = p.app.AddAttachment(logs.NewID().String(), fd(t, f), "x")
	wantCode(t, err, vaultapp.CodeNotFound)
	it, err := read[vaultapp.ItemDetail](p.app.Item(id))
	must(t, err)
	if len(it.Attachments) != 1 || it.Attachments[0].ID != a.ID {
		t.Fatal("attachments of the item")
	}
	out, err := os.Create(filepath.Join(dir, "out"))
	must(t, err)
	defer func() { _ = out.Close() }()
	must(t, p.app.SaveAttachment(id, a.ID, fd(t, out)))
	got, err := os.ReadFile(filepath.Join(dir, "out"))
	must(t, err)
	if !bytes.Equal(got, data) {
		t.Fatal("saved content")
	}
	wantCode(t, p.app.SaveAttachment(id, a.ID, -1), vaultapp.CodeInvalid)
	wantCode(t, p.app.SaveAttachment(id, "zz", fd(t, out)), vaultapp.CodeNotFound)
	must(t, p.app.RemoveAttachment(id, a.ID))
	it, err = read[vaultapp.ItemDetail](p.app.Item(id))
	must(t, err)
	if len(it.Attachments) != 0 {
		t.Fatal("attachment not removed")
	}
}

// TestShareLinks: create with chosen fields (the link goes to the clipboard), list, revoke.
func TestShareLinks(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(login("Mail", "https://mail.example.org", "alice", "pw"))
	p := w.phone()
	p.pair()
	l, err := read[[]vaultapp.ItemSummary](p.app.ListItems("all", "", "", ""))
	must(t, err)
	id := l[0].ID
	it, err := read[vaultapp.ItemDetail](p.app.Item(id))
	must(t, err)
	_, err = p.app.CreateShareLink(id, `{"fieldIds":[],"extra":1}`, "")
	wantCode(t, err, vaultapp.CodeInvalid)
	d := vaultapp.ShareLinkDraft{FieldIDs: []string{field(t, it, "password").ID}, ExpiresHours: 24, MaxViews: 1, URLs: true}
	c, err := read[vaultapp.CreatedLink](p.app.CreateShareLink(id, write(d), ""))
	must(t, err)
	if c.ID == "" || c.ClearsAfterSeconds == 0 || !bytes.HasPrefix([]byte(p.clip.get()), []byte(origin+"/share/")) {
		t.Fatalf("%+v %q", c, p.clip.get())
	}
	d.AllowPrivateKey = true
	_, err = p.app.CreateShareLink(id, write(d), "tür")
	must(t, err)
	_, err = p.app.CreateShareLink(id, `{"maxViews":1,"urls":true}`, "")
	wantCode(t, err, vaultapp.CodeInvalid)
	links, err := read[[]vaultapp.ShareLinkView](p.app.ShareLinks())
	must(t, err)
	if len(links) != 2 || links[0].Email {
		t.Fatalf("%d links", len(links))
	}
	address := "jo@example.net"
	d.Email = &address
	_, err = p.app.CreateShareLink(id, write(d), "")
	must(t, err)
	links, err = read[[]vaultapp.ShareLinkView](p.app.ShareLinks())
	must(t, err)
	if n := slices.IndexFunc(links, func(l vaultapp.ShareLinkView) bool { return l.Email }); n < 0 || links[n].CodesSent != 0 ||
		links[n].CodeFailures != 0 {
		t.Fatalf("%+v", links)
	}
	must(t, p.app.RevokeShareLink(c.ID))
	wantCode(t, p.app.RevokeShareLink("zz"), vaultapp.CodeNotFound)
	p.app.Lock()
	_, err = p.app.ShareLinks()
	wantCode(t, err, vaultapp.CodeLocked)
}

// TestApprovePairing: this phone adds a second phone, typed and scanned (05 PR-9, PR-10).
func TestApprovePairing(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	if _, err := PairingQR("x"); err == nil || err.Error() != string(vaultapp.CodeInvalid) {
		t.Fatal(err)
	}
	q := w.phone()
	// The server takes the tablet's request only after this phone opened "add device" (05 PR-11).
	q.net.noWindow = true
	_, err := q.app.StartPairing(origin, handle, "Tablet")
	wantCode(t, err, vaultapp.CodeNoPairingWindow)
	must(t, p.app.ExpectPairing())
	code, err := q.app.StartPairing(origin, handle, "Tablet")
	must(t, err)
	qr, err := PairingQR(code)
	must(t, err)
	r, err := read[vaultapp.PairingRequestView](p.app.ReceivePairingQR(qr))
	must(t, err)
	if r.Name != "Tablet" {
		t.Fatalf("%+v", r)
	}
	wantCode(t, p.app.ApprovePairing("other"), vaultapp.CodeIntegrity)
	_, err = p.app.ReceivePairing(code)
	wantCode(t, err, vaultapp.CodeInvalid) // used once
	must(t, q.app.CancelPairing())
	q.net.noWindow = false
	code, err = q.app.StartPairing(origin, handle, "Tablet")
	must(t, err)
	_, err = p.app.ReceivePairing(code)
	must(t, err)
	must(t, p.app.DeclinePairing())
	must(t, q.app.CancelPairing())
	code, err = q.app.StartPairing(origin, handle, "Tablet")
	must(t, err)
	r, err = read[vaultapp.PairingRequestView](p.app.ReceivePairing(code))
	must(t, err)
	must(t, p.app.ApprovePairing(r.AuthorityID))
	must(t, q.app.AwaitPairing())
	if q.app.LockState() != StateUnlocked {
		t.Fatal("the new phone is not unlocked")
	}
}

// TestIdPLogin: the login with the app's redirect opens the org's vault; before it, the vault stays refused.
func TestIdPLogin(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	idp := idptest.New()
	t.Cleanup(idp.Close)
	idp.Now = w.clock.Now
	keys, err := oidc.ParseKeySet(idp.JWKS())
	must(t, err)
	w.srv.SetIdPIssuers(map[string]*oidc.KeySet{idp.Issuer(): keys})
	idpConfig = idpflow.Config{HTTP: idp.Client(), Timeout: 5 * time.Second, Now: w.clock.Now}
	t.Cleanup(func() { idpConfig = idpflow.Config{} })
	lap := w.laptop
	ref, err := lap.eng.CreateOrg(ctx, lap.d)
	must(t, err)
	v, err := lap.eng.CreateVault(ctx, lap.d, logs.VaultShared, &ref.Org)
	must(t, err)
	lap.putIn(v, &items.Plain{Type: items.TypeNote, Title: "runbook"})
	p := w.phone()
	p.pair() // before the policy (a handover under it skips the org's vaults, 24 IP-18)
	pol := logs.DefaultPolicy()
	pol.IdP = &logs.IdPPolicy{Issuer: idp.Issuer(), ClientID: "symbolon", MaxAge: 12 * 3600}
	_, err = lap.eng.SetPolicy(ctx, lap.d, ref.Org, pol)
	must(t, err)
	_, err = p.app.SyncNow()
	must(t, err)
	runbook := func() int {
		l, err := read[[]vaultapp.ItemSummary](p.app.ListItems("all", "", "runbook", ""))
		must(t, err)
		return len(l)
	}
	if runbook() != 0 {
		t.Fatal("org vault open without a login")
	}
	orgs, err := read[[]vaultapp.IdPOrgView](p.app.IdPOrgs())
	must(t, err)
	if len(orgs) != 0 { // the org has no directory record on this account
		t.Fatal("orgs")
	}
	_, err = p.app.StartIdPLogin(ref.Org.String(), "http://127.0.0.1/callback")
	wantCode(t, err, vaultapp.CodeIntegrity)
	_, err = p.app.FinishIdPLogin("https://symbolon.example.org/idp-callback?code=x&state=y")
	wantCode(t, err, vaultapp.CodeNotFound)
	auth, err := p.app.StartIdPLogin(ref.Org.String(), "https://symbolon.example.org/idp-callback")
	must(t, err)
	back, err := idp.Authorize(ctx, auth)
	must(t, err)
	res, err := read[vaultapp.IdPLoginResult](p.app.FinishIdPLogin(back))
	must(t, err)
	if res.ValidUntil == "" || res.SubjectChanged {
		t.Fatalf("%+v", res)
	}
	if runbook() != 1 {
		t.Fatal("org vault still refused after the login")
	}
	must(t, p.app.CancelIdPLogin())
	p.app.Lock()
	_, err = p.app.IdPOrgs()
	wantCode(t, err, vaultapp.CodeLocked)
}
