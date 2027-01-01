package mobile

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// create makes the account "carol" on the phone and returns its codes.
func (p *phone) create() []string {
	p.w.t.Helper()
	s, err := p.app.StartAccount(origin, "carol", "Pixel", "", "invite")
	must(p.w.t, err)
	codes := strings.Split(s.Codes, "\n")
	c, err := read[vaultapp.RecoveryCodesResult](p.app.ConfirmAccount(codes[7]))
	must(p.w.t, err)
	if !c.Stored {
		p.w.t.Fatalf("created %+v", c)
	}
	return codes
}

// TestAccountOnThePhone (OI-344): a phone alone creates an account and replaces its codes; after its loss another phone
// recovers the account with a code, confirms itself by the history and removes the lost one.
func TestAccountOnThePhone(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	_, err := p.app.StartAccount("http://vault.example.org", "carol", "Pixel", "", "invite")
	wantCode(t, err, vaultapp.CodeInvalid)
	s, err := p.app.StartAccount(origin, "carol", "Pixel", "", "invite")
	must(t, err)
	if s.Server != origin || s.Handle != "carol" || s.Fingerprint == "" || s.RPID != rpid.Default || s.Replaces != 0 {
		t.Fatalf("sheet %+v", s)
	}
	if c, err := read[vaultapp.RecoveryCodesResult](p.app.ConfirmAccount("wrong")); err != nil || c.Stored || c.AttemptsLeft != 2 {
		t.Fatalf("wrong code %+v %v", c, err)
	}
	must(t, p.app.CancelSetup())
	_, err = p.app.ConfirmAccount("late")
	wantCode(t, err, vaultapp.CodeNotFound)
	p.create()
	if a, err := read[vaultapp.AccountInfo](p.app.Account()); err != nil || a != (vaultapp.AccountInfo{Handle: "carol", Server: origin, Device: "Pixel"}) {
		t.Fatalf("account %+v %v", a, err)
	}
	_, err = p.app.CreateVault("Haushalt", "shared")
	must(t, err)
	s, err = p.app.NewRecoveryCodes()
	must(t, err)
	must(t, p.app.DiscardRecoveryCodes())
	one, _, _ := strings.Cut(s.Codes, "\n")
	_, err = p.app.ConfirmRecoveryCodes(one)
	wantCode(t, err, vaultapp.CodeNotFound)
	s, err = p.app.NewRecoveryCodes()
	must(t, err)
	codes := strings.Split(s.Codes, "\n")
	if c, err := read[vaultapp.RecoveryCodesResult](p.app.ConfirmRecoveryCodes(codes[1])); err != nil || !c.Stored || s.Replaces != len(codes) {
		t.Fatalf("new codes %+v %v", c, err)
	}

	q := w.phone()
	q.net = p.net
	app, err := open(q.dir, q.keys, q.clip, q.urls, q.lock, nil, p.net, w.clock)
	must(t, err)
	q.app = app
	_, err = q.app.StartRecovery("http://vault.example.org", "carol", "Neues Handy", "")
	wantCode(t, err, vaultapp.CodeInvalid)
	wantCode(t, q.app.FinishRecovery(codes[0]), vaultapp.CodeNotFound)
	fp, err := q.app.StartRecovery(origin, "carol", "Neues Handy", "")
	must(t, err)
	if fp != s.Fingerprint {
		t.Fatalf("fingerprint %s, sheet %s", fp, s.Fingerprint)
	}
	must(t, q.app.FinishRecovery(codes[0]))
	h, err := read[vaultapp.AccountHistory](q.app.AccountHistory())
	must(t, err)
	past := h.Authorities
	first, last := past[0], past[len(past)-1]
	if h.Own != "exact" || first.Name != "Pixel" || first.Kind != "device" || first.AddedAt == nil || first.AddedBy != "" ||
		past[1].RemovedAt == nil || !last.Current || last.AddedBy == "" {
		t.Fatalf("history %+v", h)
	}
	wantCode(t, q.app.ConfirmByHistory("00", h.Own), vaultapp.CodeChanged)
	must(t, q.app.ConfirmByHistory(h.Head, h.Own))
	_, err = q.app.AccountHistory()
	wantCode(t, err, vaultapp.CodeInvalid)
	r, err := read[vaultapp.SecurityReport](q.app.SecurityReport())
	must(t, err)
	var lost string
	for i := range len(r.Devices) {
		if d := r.Devices[i]; !d.Current {
			lost = d.ID
		}
	}
	wantCode(t, q.app.RenameDevice(lost, " "), vaultapp.CodeInvalid)
	must(t, q.app.RenameDevice(lost, "Verloren"))
	r, err = read[vaultapp.SecurityReport](q.app.SecurityReport())
	must(t, err)
	named := false
	for i := range len(r.Devices) {
		d := r.Devices[i]
		named = named || d.ID == lost && d.Name == "Verloren" && d.Registered != ""
	}
	pre, err := read[vaultapp.RemovalPlan](q.app.PreviewDeviceRemoval(lost))
	must(t, err)
	if !named || pre.Registered == "" || !slices.Equal(pre.Vaults, []vaultapp.PlannedVault{{Name: "Haushalt", Action: "rotate"}}) || pre.Items != 0 {
		t.Fatalf("preview %+v", pre)
	}
	_, err = q.app.PreviewDeviceRemoval("zz")
	wantCode(t, err, vaultapp.CodeNotFound)
	wantCode(t, q.app.RemoveDevice("zz"), vaultapp.CodeNotFound)
	must(t, q.app.RemoveDevice(lost))
	r, err = read[vaultapp.SecurityReport](q.app.SecurityReport())
	must(t, err)
	if len(r.Devices) != 1 {
		t.Fatalf("%d devices", len(r.Devices))
	}
}

// TestDeleteAccount: the deletion names what it waits for, then leaves nothing on the phone.
func TestDeleteAccount(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	_, err := p.app.DeleteAccount("bob")
	wantCode(t, err, vaultapp.CodeInvalid)
	from := w.clock.Now().Add(48 * time.Hour)
	p.net.deletionErr = &client.DeletionWaitError{From: from}
	d, err := read[vaultapp.DeletionResult](p.app.DeleteAccount(handle))
	must(t, err)
	if d.Deleted || d.AllowedFrom == nil || len(d.Blockers) != 0 {
		t.Fatalf("too early %+v", d)
	}
	p.net.deletionErr = nil
	o, _ := w.stranger()
	w.join(o)
	d, err = read[vaultapp.DeletionResult](p.app.DeleteAccount(handle))
	must(t, err)
	if d.Deleted || d.AllowedFrom != nil || len(d.Blockers) != 1 || d.Blockers[0].Name == "" {
		t.Fatalf("the only owner %+v", d)
	}
	q := w.phone()
	q.create()
	d, err = read[vaultapp.DeletionResult](q.app.DeleteAccount("carol"))
	must(t, err)
	if !d.Deleted || !d.LocalRemoved || len(q.keys.secrets) != 0 {
		t.Fatalf("deleted %+v", d)
	}
	if st, err := q.app.Setup(); err != nil || st.Kind != "new" {
		t.Fatalf("setup %+v %v", st, err)
	}
}

// TestRequestLinks (OI-170): a request goes to the clipboard, its answer waits unconfirmed with the secret hidden, and is
// taken into the vault or discarded.
func TestRequestLinks(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	_, err := p.app.CreateRequestLink("", "")
	wantCode(t, err, vaultapp.CodeInvalid)
	vault := w.laptop.personal().String()
	draft := vaultapp.RequestLinkDraft{VaultID: vault, Purpose: "WLAN", ExpiresHours: 24, MaxSubmissions: 2,
		Fields: []vaultapp.RequestFieldDraft{{Name: "Name"}, {Name: "Schlüssel", Concealed: true}}}
	c, err := read[vaultapp.CreatedLink](p.app.CreateRequestLink(write(draft), "tür"))
	must(t, err)
	if c.ID == "" || c.ClearsAfterSeconds != 30 {
		t.Fatalf("created %+v", c)
	}
	w.answer(p.clip.get(), "tür", "gast", "geheim")
	w.answer(p.clip.get(), "tür", "zweiter", "auch")
	in, err := read[[]vaultapp.RequestInboxView](p.app.RequestInbox())
	must(t, err)
	if len(in) != 1 || len(in[0].Submissions) != 2 {
		t.Fatalf("inbox %+v", in)
	}
	r, s := in[0], in[0].Submissions[0]
	if r.RequestID != c.ID || r.Purpose != "WLAN" || r.VaultName == nil || !r.Writable || s.ReceivedAt == "" ||
		s.DuplicateOf != nil || s.Damaged || len(s.Fields) != 2 || deref(s.Fields[0].Value) != "gast" ||
		s.Fields[1] != (vaultapp.SubmissionField{Name: "Schlüssel", Concealed: true}) {
		t.Fatalf("inbox %+v", in)
	}
	if v, err := p.app.RevealSubmissionValue(c.ID, s.Seq, 1); err != nil || v != "geheim" {
		t.Fatalf("revealed %q %v", v, err)
	}
	for title, want := range map[string]string{"": "WLAN", "Gäste": "Gäste"} {
		in, err = read[[]vaultapp.RequestInboxView](p.app.RequestInbox())
		must(t, err)
		id, err := p.app.AcceptSubmission(c.ID, in[0].Submissions[0].Seq, title)
		must(t, err)
		if it, err := read[vaultapp.ItemDetail](p.app.Item(id)); err != nil || it.Title != want {
			t.Fatalf("taken %+v %v", it, err)
		}
	}
	wantCode(t, p.app.DiscardSubmission(c.ID, 0), vaultapp.CodeNotFound)
	wantCode(t, p.app.RevokeRequestLink("zz"), vaultapp.CodeNotFound)
	must(t, p.app.RevokeRequestLink(c.ID))
	l, err := read[[]vaultapp.RequestLinkView](p.app.RequestLinks())
	must(t, err)
	if r := l[0]; len(l) != 1 || r.ID != c.ID || r.State != "revoked" || deref(r.Purpose) != "WLAN" || r.VaultName == nil ||
		r.ExpiresAt == "" || r.MaxSubmissions != 2 || r.Submissions != 2 {
		t.Fatalf("requests %+v", r)
	}
	address := "x@y"
	draft.Email = &address
	_, err = p.app.CreateRequestLink(write(draft), "")
	wantCode(t, err, vaultapp.CodeMailAddress)
	address = "ann@example.org"
	_, err = p.app.CreateRequestLink(write(draft), "")
	must(t, err)
	l, err = read[[]vaultapp.RequestLinkView](p.app.RequestLinks())
	must(t, err)
	if n := slices.IndexFunc(l, func(r vaultapp.RequestLinkView) bool { return r.Email }); n < 0 || l[n].ID == c.ID {
		t.Fatalf("requests %+v", l)
	}
	p.app.Lock()
	_, err = p.app.RequestLinks()
	wantCode(t, err, vaultapp.CodeLocked)
	_, err = p.app.RequestInbox()
	wantCode(t, err, vaultapp.CodeLocked)
	_, err = p.app.Account()
	wantCode(t, err, vaultapp.CodeLocked)
}

// answer plays somebody who fills in the form of a request link.
func (w *world) answer(url, password string, values ...string) {
	w.t.Helper()
	_, fragment, _ := strings.Cut(url, "#")
	l, err := requestlink.ParseFragment(fragment)
	must(w.t, err)
	sub, err := requestlink.NewSubmitter(l, password)
	must(w.t, err)
	anon := w.srv.Session(logs.ID{})
	terms, blob, err := anon.OpenRequestLink(context.Background(), l.ID, sub.Access(), "")
	must(w.t, err)
	_, _, err = sub.Open(terms, blob)
	must(w.t, err)
	enc, ct, err := sub.Seal(values)
	must(w.t, err)
	must(w.t, anon.SubmitRequestLink(context.Background(), l.ID, sub.Access(), "", enc, ct))
}
