package vaultapp

import (
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
)

// submit plays the submitter of a request link: it opens the form through the memserver and sends values.
func (w *world) submit(url, pw string, values ...string) error {
	w.t.Helper()
	prefix := origin + requestlink.Path + "#"
	if !strings.HasPrefix(url, prefix) {
		w.t.Fatalf("link %q", url)
	}
	l, err := requestlink.ParseFragment(strings.TrimPrefix(url, prefix))
	must(w.t, err)
	sub, err := requestlink.NewSubmitter(l, pw)
	must(w.t, err)
	anon := w.srv.Session(logs.ID{})
	terms, blob, err := anon.OpenRequestLink(context.Background(), l.ID, sub.Access(), "")
	if err != nil {
		return err
	}
	if _, _, err := sub.Open(terms, blob); err != nil {
		return err
	}
	enc, ct, err := sub.Seal(values)
	must(w.t, err)
	return anon.SubmitRequestLink(context.Background(), l.ID, sub.Access(), "", enc, ct)
}

// openShare plays the recipient of a share link.
func (w *world) openShare(url, pw string) (sharelink.Content, error) {
	w.t.Helper()
	prefix := origin + sharelink.Path + "#"
	if !strings.HasPrefix(url, prefix) {
		w.t.Fatalf("link %q", url)
	}
	l, err := sharelink.ParseFragment(strings.TrimPrefix(url, prefix))
	must(w.t, err)
	o, err := sharelink.NewOpener(l, pw)
	must(w.t, err)
	meta, blob, err := w.srv.Session(logs.ID{}).OpenShareLink(context.Background(), l.ID, o.Access(), "")
	if err != nil {
		return sharelink.Content{}, err
	}
	c, _, err := o.Open(meta, blob)
	return c, err
}

func (x *desk) personalID() string { return x.w.phone.personal().String() }

func wlan(vault string) RequestLinkDraft {
	return RequestLinkDraft{Purpose: " WLAN im Büro ", VaultID: vault, ExpiresHours: 48, MaxSubmissions: 3,
		Fields: []RequestFieldDraft{{Name: "SSID"}, {Name: "Schlüssel", Concealed: true}}}
}

// TestRequestLinks (spec/18, OI-170): create copies the link (never returned to the webview); submissions show
// unconfirmed with concealed values masked and control characters visible; reveal, accept into the target vault,
// discard and revoke.
func TestRequestLinks(t *testing.T) {
	w, x := paired(t)
	c, err := x.b.CreateRequestLink(wlan(x.personalID()))
	must(t, err)
	url := x.clip.get()
	if c.ClearsAfterSeconds != 30 || c.ID == "" || !strings.Contains(url, c.ID[:0]+requestlink.Path) {
		t.Fatalf("created %+v, clipboard %q", c, url)
	}
	must(t, w.submit(url, "", "büro\u202e-net", "geheim 1"))
	must(t, w.submit(url, "", "gast", ""))
	links, err := x.b.ListRequestLinks()
	must(t, err)
	if len(links) != 1 || *links[0].Purpose != "WLAN im Büro" || *links[0].VaultName != "Persönlich" ||
		links[0].Pending != 2 || links[0].State != "active" {
		t.Fatalf("links %+v", links)
	}
	in, err := x.b.GetRequestInbox()
	must(t, err)
	if len(in) != 1 || len(in[0].Submissions) != 2 || !in[0].Writable {
		t.Fatalf("inbox %+v", in)
	}
	s1 := in[0].Submissions[0]
	if s1.Damaged || s1.DuplicateOf != nil || len(s1.Fields) != 2 || *s1.Fields[0].Value != "büro\\u202e-net" ||
		s1.Fields[1].Value != nil || !s1.Fields[1].Concealed {
		t.Fatalf("submission %+v", s1)
	}
	req := in[0].RequestID
	v, err := x.b.RevealSubmissionValue(req, 1, 1)
	must(t, err)
	if v != "geheim 1" {
		t.Fatalf("revealed %q", v)
	}
	for _, i := range []int{-1, 2} {
		_, err := x.b.RevealSubmissionValue(req, 1, i)
		wantCode(t, err, CodeNotFound)
	}
	_, err = x.b.RevealSubmissionValue(req, 9, 0)
	wantCode(t, err, CodeNotFound)
	_, err = x.b.RevealSubmissionValue("zz", 1, 0)
	wantCode(t, err, CodeNotFound)

	id, err := x.b.AcceptSubmission(req, 1, nil)
	must(t, err)
	d, err := x.b.GetItem(id)
	must(t, err)
	if d.Title != "WLAN im Büro" || len(d.Fields) != 2 || d.Fields[1].Kind != items.KindHidden ||
		*d.Fields[0].Value != "büro\u202e-net" || !strings.Contains(*d.Notes, "not confirmed") {
		t.Fatalf("imported %+v", d)
	}
	id2, err := x.b.AcceptSubmission(req, 2, ptr(" Gast "))
	must(t, err)
	if d, _ := x.b.GetItem(id2); d.Title != "Gast" || len(d.Fields) != 1 {
		t.Fatalf("imported with a title %+v", d)
	}
	if in, _ := x.b.GetRequestInbox(); len(in) != 0 {
		t.Fatalf("inbox after accepting %+v", in)
	}
	must(t, w.submit(url, "", "dritte", "x"))
	must(t, x.b.DiscardSubmission(req, 3))
	for _, seq := range []int{0, requestlink.MaxSubmissions + 1} {
		wantCode(t, x.b.DiscardSubmission(req, seq), CodeNotFound)
	}
	wantCode(t, x.b.DiscardSubmission("zz", 1), CodeNotFound)
	must(t, x.b.RevokeRequestLink(req))
	wantCode(t, x.b.RevokeRequestLink("zz"), CodeNotFound)
	if links, _ := x.b.ListRequestLinks(); links[0].State != "revoked" {
		t.Fatalf("after revoking %+v", links)
	}
	if err := w.submit(url, "", "a", "b"); err == nil {
		t.Fatal("a revoked link took a submission")
	}
}

// TestRequestLinkServer (18 §6): a replayed submission is flagged, a damaged one shows as damaged and cannot be
// revealed or accepted, a state that does not open leaves the request out of the inbox; drafts out of bounds are
// refused before anything is stored.
func TestRequestLinkServer(t *testing.T) {
	w, x := paired(t)
	pw := "lang genug!"
	dr := wlan(x.personalID())
	dr.Password = &pw
	_, err := x.b.CreateRequestLink(dr)
	must(t, err)
	url := x.clip.get()
	must(t, w.submit(url, pw, "a", "b"))
	w.net.subsTamper = func(subs []client.RequestSubmission) []client.RequestSubmission {
		dup := subs[0]
		dup.Seq = 2
		bad := subs[0]
		bad.Seq, bad.Enc, bad.Ct = 3, append([]byte{}, subs[0].Enc...), []byte{1, 2, 3}
		bad.Enc[0] ^= 1
		return append(subs, dup, bad)
	}
	in, err := x.b.GetRequestInbox()
	must(t, err)
	subs := in[0].Submissions
	if len(subs) != 3 || *subs[1].DuplicateOf != 1 || !subs[2].Damaged || len(subs[2].Fields) != 0 ||
		subs[2].DuplicateOf != nil {
		t.Fatalf("submissions %+v", subs)
	}
	_, err = x.b.RevealSubmissionValue(in[0].RequestID, 3, 0)
	wantCode(t, err, CodeIntegrity)
	_, err = x.b.AcceptSubmission(in[0].RequestID, 3, nil)
	wantCode(t, err, CodeIntegrity)
	w.net.subsTamper = func([]client.RequestSubmission) []client.RequestSubmission { return nil }
	if in, _ := x.b.GetRequestInbox(); len(in) != 0 {
		t.Fatalf("inbox without submissions %+v", in)
	}
	w.net.subsTamper = nil
	w.net.stateTamper = func(b []byte) []byte { return append(b[:len(b)-1:len(b)-1], b[len(b)-1]^1) }
	if in, _ := x.b.GetRequestInbox(); len(in) != 0 {
		t.Fatalf("inbox with a damaged state %+v", in)
	}
	links, err := x.b.ListRequestLinks()
	must(t, err)
	if links[0].Purpose != nil || links[0].VaultID != nil {
		t.Fatalf("list with a damaged state %+v", links)
	}
	_, err = x.b.AcceptSubmission(links[0].ID, 1, nil)
	wantCode(t, err, CodeIntegrity)
	w.net.stateTamper = nil

	// Drafts out of bounds.
	bad := []func(*RequestLinkDraft){
		func(d *RequestLinkDraft) { d.VaultID = "zz" },
		func(d *RequestLinkDraft) { d.VaultID = logs.NewID().String() },
		func(d *RequestLinkDraft) { d.ExpiresHours = 0 },
		func(d *RequestLinkDraft) { d.ExpiresHours = maxLinkHours + 1 },
		func(d *RequestLinkDraft) { d.MaxSubmissions = 0 },
		func(d *RequestLinkDraft) { d.MaxSubmissions = requestlink.MaxSubmissions + 1 },
		func(d *RequestLinkDraft) { d.Purpose = "" },
		func(d *RequestLinkDraft) { d.Fields = nil },
	}
	for i, f := range bad {
		d := wlan(x.personalID())
		f(&d)
		if _, err := x.b.CreateRequestLink(d); err == nil {
			t.Fatalf("draft %d accepted", i)
		}
	}
	if links, _ := x.b.ListRequestLinks(); len(links) != 1 {
		t.Fatalf("refused drafts stored %d links", len(links))
	}
	// Server failures.
	w.net.listErr = nil
	for _, f := range []func() error{
		func() error { _, err := x.b.ListRequestLinks(); return err },
		func() error { _, err := x.b.GetRequestInbox(); return err },
		func() error { _, err := x.b.CreateRequestLink(wlan(x.personalID())); return err },
	} {
		w.net.down = errInjected
		wantCode(t, f(), CodeUnknown)
		w.net.down = nil
	}
	items := func() int {
		list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
		must(t, err)
		return len(list)
	}
	before := items()
	w.net.deleteErr = errInjected // after the write, deleting the submission fails
	for range 2 {
		_, err = x.b.AcceptSubmission(in[0].RequestID, 1, nil)
		wantCode(t, err, CodeUnknown)
	}
	w.net.deleteErr = nil
	if in, err := x.b.GetRequestInbox(); err != nil || len(in) != 1 {
		t.Fatalf("inbox %+v, %v", in, err)
	}
	id, err := x.b.AcceptSubmission(in[0].RequestID, 1, nil) // only deletes
	must(t, err)
	if _, err := x.b.GetItem(id); err != nil || items() != before+1 {
		t.Fatalf("%d items after %d: %v", items(), before, err)
	}
	if in, err := x.b.GetRequestInbox(); err != nil || len(in) != 0 {
		t.Fatalf("inbox %+v, %v", in, err)
	}
	if x.app.s.vaultName(logs.NewID()) != nil {
		t.Fatal("a vault this device does not read has a name")
	}
}

// TestSwappedSubmission (18 RL-3): the server delivers another answer under the number of the one that was shown.
func TestSwappedSubmission(t *testing.T) {
	w, x := paired(t)
	_, err := x.b.CreateRequestLink(wlan(x.personalID()))
	must(t, err)
	url := x.clip.get()
	must(t, w.submit(url, "", "netz", "geheim"))
	must(t, w.submit(url, "", "netz", "von wem anders"))
	links, err := x.b.ListRequestLinks()
	must(t, err)
	req := links[0].ID
	_, err = x.b.AcceptSubmission(req, 1, nil)
	wantCode(t, err, CodeChanged) // not shown yet
	_, err = x.b.GetRequestInbox()
	must(t, err)
	for _, swap := range []func(a, b *client.RequestSubmission){
		func(a, b *client.RequestSubmission) { a.Enc, a.Ct = b.Enc, b.Ct },
		func(a, b *client.RequestSubmission) { a.Seq, b.Seq = b.Seq, a.Seq },
	} {
		w.net.subsTamper = func(subs []client.RequestSubmission) []client.RequestSubmission {
			swap(&subs[0], &subs[1])
			return subs
		}
		_, err = x.b.AcceptSubmission(req, 1, nil)
		wantCode(t, err, CodeChanged)
		_, err = x.b.RevealSubmissionValue(req, 1, 1)
		wantCode(t, err, CodeChanged)
	}
	if _, err = x.b.GetRequestInbox(); err != nil {
		t.Fatal(err)
	}
	v, err := x.b.RevealSubmissionValue(req, 1, 1) // shown again as it is now
	if err != nil || v != "von wem anders" {
		t.Fatalf("%q %v", v, err)
	}
	// Each part alone counts: a sender can use an encapsulated key twice.
	s := x.app.s
	rid, _ := parseID(req)
	id := answerID{rid, 1}
	seen := *s.answers[id]
	for _, other := range []client.RequestSubmission{{Enc: seen.enc, Ct: []byte("x")}, {Enc: []byte("x"), Ct: seen.ct}} {
		s.answers[id] = &answer{enc: other.Enc, ct: other.Ct}
		_, err = x.b.AcceptSubmission(req, 1, nil)
		wantCode(t, err, CodeChanged)
		s.answers[id] = &answer{enc: seen.enc, ct: seen.ct, item: "imported"}
		s.show(id, other)
		if s.answers[id].item != "" {
			t.Fatal("another answer counts as imported")
		}
	}
	s.answers[id] = &seen
	_, err = x.b.AcceptSubmission(req, 1, nil)
	must(t, err)
}

// TestRequestLinkReadOnly (UC-2): an unconfirmed device creates no request and imports nothing; a request into a
// vault the device cannot write is shown as not writable.
func TestRequestLinkReadOnly(t *testing.T) {
	w, x := paired(t)
	_, err := x.b.CreateRequestLink(wlan(x.personalID()))
	must(t, err)
	must(t, w.submit(x.clip.get(), "", "a", "b"))
	unconfirm(t, x)
	_, err = x.b.CreateRequestLink(wlan(x.personalID()))
	wantCode(t, err, CodeInvalid)
	in, err := x.b.GetRequestInbox()
	must(t, err)
	if in[0].Writable {
		t.Fatal("an unconfirmed device writes")
	}
	_, err = x.b.AcceptSubmission(in[0].RequestID, 1, nil)
	wantCode(t, err, CodeInvalid)
	_, err = x.b.CreateShareLink("x", ShareLinkDraft{})
	wantCode(t, err, CodeInvalid)
}

// TestShareLinks (spec/08, OI-75): a share link of chosen parts of an item goes to the clipboard; the recipient
// opens exactly those parts; list and revoke; the org policy and the private-key rule are enforced.
func TestShareLinks(t *testing.T) {
	w, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	pw := "ein langes Passwort"
	c, err := x.b.CreateShareLink(d.ID, ShareLinkDraft{FieldIDs: []string{d.Fields[1].ID}, URLs: true, Notes: true,
		ExpiresHours: 24, MaxViews: 2, Password: &pw})
	must(t, err)
	content, err := w.openShare(x.clip.get(), pw)
	must(t, err)
	if content.Title != "Mail" || len(content.Fields) != 2 || content.Fields[0].Name != "URL" ||
		content.Fields[1].Value != "correct horse battery staple 42!" || !content.Fields[1].Concealed {
		t.Fatalf("content %+v", content)
	}
	links, err := x.b.ListShareLinks()
	must(t, err)
	if len(links) != 1 || links[0].ID != c.ID || links[0].Views != 1 || links[0].LastViewAt == nil ||
		links[0].MaxViews != 2 {
		t.Fatalf("links %+v", links)
	}
	must(t, x.b.RevokeShareLink(c.ID))
	wantCode(t, x.b.RevokeShareLink("zz"), CodeNotFound)
	if _, err := w.openShare(x.clip.get(), pw); err == nil {
		t.Fatal("a revoked link opened")
	}
	_, err = x.b.CreateShareLink(d.ID, ShareLinkDraft{FieldIDs: []string{d.Fields[0].ID}, Title: ptr(" "),
		ExpiresHours: 1, MaxViews: 1})
	must(t, err)
	if content, _ := w.openShare(x.clip.get(), ""); content.Title != untitled || content.Fields[0].Concealed {
		t.Fatalf("content %+v", content)
	}

	bad := []ShareLinkDraft{
		{ExpiresHours: 1, MaxViews: 1},                                  // nothing to share
		{Notes: true, ExpiresHours: 1, MaxViews: 1},                     // the item has no notes
		{FieldIDs: []string{"9.9"}, ExpiresHours: 1, MaxViews: 1},       // not a field of the shown revision
		{URLs: true, ExpiresHours: 0, MaxViews: 1},                      // lifetime
		{URLs: true, ExpiresHours: 1, MaxViews: 0},                      // views
		{URLs: true, ExpiresHours: 1, MaxViews: sharelink.MaxViews + 1}, // views
		{URLs: true, Title: ptr(strings.Repeat("x", sharelink.MaxTitle+1)), ExpiresHours: 1, MaxViews: 1},
	}
	for i, dr := range bad {
		if _, err := x.b.CreateShareLink(d.ID, dr); err == nil {
			t.Fatalf("draft %d accepted", i)
		}
	}
	_, err = x.b.CreateShareLink("zz", ShareLinkDraft{URLs: true, ExpiresHours: 1, MaxViews: 1})
	wantCode(t, err, CodeNotFound)
	for _, f := range []func() error{
		func() error { _, err := x.b.ListShareLinks(); return err },
		func() error {
			_, err := x.b.CreateShareLink(d.ID, ShareLinkDraft{URLs: true, ExpiresHours: 1, MaxViews: 1})
			return err
		},
	} {
		w.net.down = errInjected
		wantCode(t, f(), CodeUnknown)
		w.net.down = nil
	}
	x.clip.setErr = errInjected
	_, err = x.b.CreateShareLink(d.ID, ShareLinkDraft{URLs: true, ExpiresHours: 1, MaxViews: 1})
	wantCode(t, err, CodeUnavailable)
	x.clip.setErr = nil
}

// TestLinkMail (18 §10, OI-176): with an address both kinds of link open only with the code mailed to it; the lists
// count codes without naming the address. A bad address and a server that mails nothing have codes of their own, and
// nothing reaches the clipboard then.
func TestLinkMail(t *testing.T) {
	w, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	share := ShareLinkDraft{URLs: true, ExpiresHours: 1, MaxViews: 1, Email: ptr(" Jo@Example.NET ")}
	_, err = x.b.CreateShareLink(d.ID, share)
	must(t, err)
	l, err := sharelink.ParseFragment(strings.TrimPrefix(x.clip.get(), origin+sharelink.Path+"#"))
	must(t, err)
	o, err := sharelink.NewOpener(l, "")
	must(t, err)
	ctx := context.Background()
	page := w.srv.Session(logs.ID{})
	if _, _, err := page.OpenShareLink(ctx, l.ID, o.Access(), ""); err == nil {
		t.Fatal("the share opened without a code")
	}
	must(t, page.SendShareLinkCode(ctx, l.ID, o.Access(), o.MailKey()))
	if _, _, err := page.OpenShareLink(ctx, l.ID, o.Access(), "wrong"); err == nil {
		t.Fatal("the share opened with a wrong code")
	}
	meta, blob, err := page.OpenShareLink(ctx, l.ID, o.Access(), w.srv.Mails()[0].Code)
	must(t, err)
	_, _, err = o.Open(meta, blob)
	must(t, err)

	request := wlan(x.personalID())
	request.Email = ptr("ann@example.org")
	_, err = x.b.CreateRequestLink(request)
	must(t, err)
	r, err := requestlink.ParseFragment(strings.TrimPrefix(x.clip.get(), origin+requestlink.Path+"#"))
	must(t, err)
	sub, err := requestlink.NewSubmitter(r, "")
	must(t, err)
	must(t, page.SendRequestLinkCode(ctx, r.ID, sub.Access(), sub.MailKey()))
	for range 2 {
		if _, _, err := page.OpenRequestLink(ctx, r.ID, sub.Access(), "wrong"); err == nil {
			t.Fatal("the request opened with a wrong code")
		}
	}
	if m := w.srv.Mails(); len(m) != 2 || m[0].Address != "Jo@example.net" || m[1].Address != "ann@example.org" {
		t.Fatalf("mails %+v", m)
	}

	shares, err := x.b.ListShareLinks()
	must(t, err)
	requests, err := x.b.ListRequestLinks()
	must(t, err)
	if shares[0].LinkMail != (LinkMail{true, 1, 1}) || requests[0].LinkMail != (LinkMail{true, 1, 2}) {
		t.Fatalf("lists %+v %+v", shares[0], requests[0])
	}

	before := x.clip.get()
	refused := func(email *string, share, request Code) {
		t.Helper()
		_, err := x.b.CreateShareLink(d.ID, ShareLinkDraft{URLs: true, ExpiresHours: 1, MaxViews: 1, Email: email})
		wantCode(t, err, share)
		dr := wlan(x.personalID())
		dr.Email = email
		_, err = x.b.CreateRequestLink(dr)
		wantCode(t, err, request)
	}
	refused(ptr("x@y"), CodeMailAddress, CodeMailAddress)
	refused(ptr(""), CodeMailAddress, CodeMailAddress)
	w.net.down = errInjected
	refused(ptr("jo@example.net"), CodeUnknown, CodeUnknown)
	w.net.down = nil
	w.srv.DisableMailConfirm()
	refused(ptr("jo@example.net"), CodeNoMail, CodeNoMail)
	if x.clip.get() != before {
		t.Fatal("a refused link reached the clipboard")
	}
	// Without an address the same answer of the server keeps its meaning.
	if err := mailRefused(sync.ErrSequence, ""); err != sync.ErrSequence {
		t.Fatal(err)
	}
}

// TestShareLinkRules: a private SSH key is shared only when allowed; an org policy bounds links from its vaults
// (13 PO-6).
func TestShareLinkRules(t *testing.T) {
	tm := newTeam(t)
	w, x, ph := tm.w, tm.x, tm.w.phone
	key, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	k := sshPlain("deploy", key)
	ph.put(ph.personal(), logs.NewID(), k)
	item := logs.NewID()
	ph.put(tm.vault, item, &items.Plain{Type: items.TypeLogin, Title: "Ops-Login", Notes: "Rotation jeden Monat",
		Fields: []items.Field{{Kind: items.KindPassword, Label: "Root", Value: "pw"}}})
	p := logs.DefaultPolicy()
	p.ShareLinks = logs.ShareLinksPassword
	p.BreachCheck = false
	_, err = ph.eng.SetPolicy(w.ctx, ph.d, tm.org, p)
	must(t, err)
	q, err := tm.bob.eng.Proposals(w.ctx, tm.org)
	must(t, err)
	_, err = tm.bob.eng.Approve(w.ctx, tm.bob.d, tm.org, q[0].ID)
	must(t, err)
	_, err = x.b.SyncNow()
	must(t, err)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "all"})
	must(t, err)
	for _, it := range list {
		d, err := x.b.GetItem(it.ID)
		must(t, err)
		ids := []string{}
		for _, f := range d.Fields {
			ids = append(ids, f.ID)
		}
		dr := ShareLinkDraft{FieldIDs: ids, Notes: true, ExpiresHours: 1, MaxViews: 1}
		switch d.Title {
		case "Ops-Login":
			_, err := x.b.CreateShareLink(d.ID, dr)
			wantCode(t, err, CodeInvalid) // the policy asks for a password
			dr.Password = ptr("lang genug!")
			_, err = x.b.CreateShareLink(d.ID, dr)
			must(t, err)
		case k.Title:
			_, err := x.b.CreateShareLink(d.ID, dr)
			wantCode(t, err, CodeInvalid)
			dr.AllowPrivateKey = true
			_, err = x.b.CreateShareLink(d.ID, dr)
			must(t, err)
		}
	}
	if links, _ := x.b.ListShareLinks(); len(links) != 2 {
		t.Fatalf("links %+v", links)
	}
	// The org's policy switches the breach check off for its vault (13 PO-2): only the personal item is asked.
	f := &fakeRange{}
	enableBreach(t, x, f)
	if r, err := x.b.GetSecurityReport(); err != nil || r.BreachCheck.Status != "checked" || len(f.asked) != 0 {
		t.Fatalf("breach check %+v %v, asked %v", r.BreachCheck, err, f.asked)
	}
}

// TestSecretRateLimit (OI-78): revealing and copying stop at the limit with "quota" and work again later.
func TestSecretRateLimit(t *testing.T) {
	w, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	n := 0
	for {
		_, err := x.b.RevealField(d.ID, d.Fields[1].ID)
		if err != nil {
			wantCode(t, err, CodeQuota)
			break
		}
		n++
	}
	if n != secretWindows[0].N {
		t.Fatalf("%d reveals before the limit", n)
	}
	_, err = x.b.CopyField(d.ID, d.Fields[1].ID)
	wantCode(t, err, CodeQuota)
	_, err = x.b.CreateShareLink(d.ID, ShareLinkDraft{URLs: true, ExpiresHours: 1, MaxViews: 1})
	wantCode(t, err, CodeQuota)
	_, err = x.b.CreateRequestLink(wlan(x.personalID()))
	wantCode(t, err, CodeQuota)
	_, err = x.b.RevealSubmissionValue("zz", 1, 0)
	wantCode(t, err, CodeQuota)
	_, err = x.b.CopyTotpCode(d.ID)
	wantCode(t, err, CodeQuota)
	_, err = x.b.RevealDiffValue(d.ID, 0, 0, "0")
	wantCode(t, err, CodeQuota)
	w.clock.advance(secretWindows[0].D)
	_, err = x.b.RevealField(d.ID, d.Fields[1].ID)
	must(t, err)
}
