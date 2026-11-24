package e2e_test

import (
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestRequestLinkEndToEnd: a device creates a request link with a password over TLS and Postgres; an anonymous
// submitter derives the access secret, opens the form, checks the pin and submits; the limit and the failed-attempt
// counter are enforced by the real server; the requester reads its inbox with the account key, opens the submission
// and files it as an item in the target vault, then deletes it at the server (spec/18).
func TestRequestLinkEndToEnd(t *testing.T) {
	w := newWorld(t)
	alice := w.newAccount("alice")
	now := uint64(time.Now().Unix())
	owner := requestlink.Owner{Account: alice.d.Log().Account(), AK: alice.d.AK(), Epoch: alice.d.AKEpoch()}
	r, err := requestlink.Create(requestlink.Options{Purpose: "Zugang zum Router web-01",
		Fields: []requestlink.Field{{Name: "Benutzer"}, {Name: "Passwort", Concealed: true}}, Password: "call me for it",
		Created: now, Expires: now + 3600, MaxSubmissions: 1, Vault: alice.vault}, owner)
	ok(t, err)
	ok(t, alice.s.CreateRequestLink(w.ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, nil))

	// The submitter has only the URL and the password.
	l, err := requestlink.ParseFragment(r.Link.Fragment())
	ok(t, err)
	submitter := w.cl.Anonymous()
	wrong, err := requestlink.NewSubmitter(l, "call me for its")
	ok(t, err)
	if _, _, err := submitter.OpenRequestLink(w.ctx, l.ID, wrong.Access(), ""); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("wrong password: %v", err)
	}
	s, err := requestlink.NewSubmitter(l, "call me for it")
	ok(t, err)
	terms, blob, err := submitter.OpenRequestLink(w.ctx, l.ID, s.Access(), "")
	ok(t, err)
	_, form, err := s.Open(terms, blob)
	ok(t, err)
	if form.Purpose != "Zugang zum Router web-01" || !form.Fields[1].Concealed {
		t.Fatalf("form: %+v", form)
	}
	enc, ct, err := s.Seal([]string{"admin", "correct horse"})
	ok(t, err)
	ok(t, submitter.SubmitRequestLink(w.ctx, l.ID, s.Access(), "", enc, ct))
	if err := submitter.SubmitRequestLink(w.ctx, l.ID, s.Access(), "", enc, ct); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("second submission to a one-shot request: %v", err)
	}
	links, err := alice.s.ListRequestLinks(w.ctx)
	ok(t, err)
	if len(links) != 1 || links[0].State != "used" || links[0].Pending != 1 || links[0].Failed != 1 {
		t.Fatalf("owner's list: %+v", links)
	}

	// The requester's inbox, on the device that holds AK.
	state, subs, err := alice.s.RequestInbox(w.ctx, r.Link.ID)
	ok(t, err)
	in, err := requestlink.OpenState(state, r.Link.ID, owner.Account, alice.d.AKOf)
	ok(t, err)
	if in.Vault() != alice.vault || len(subs) != 1 {
		t.Fatalf("inbox: %d submissions", len(subs))
	}
	values, err := in.Open(subs[0].Enc, subs[0].Ct)
	ok(t, err)
	if values[1] != "correct horse" {
		t.Fatalf("values: %q", values)
	}
	item := logs.NewID()
	alice.writeIn(in.Vault(), item, &items.Plain{Type: items.TypeLogin, Title: in.Form().Purpose, Fields: []items.Field{
		{Kind: items.KindText, Label: "Benutzer", Value: values[0]}, {Kind: items.KindHidden, Label: "Passwort", Value: values[1]}}})
	if got := alice.read(item); got != "Zugang zum Router web-01" {
		t.Fatalf("imported item: %q", got)
	}
	ok(t, alice.s.DeleteRequestSubmission(w.ctx, r.Link.ID, subs[0].Seq))
	if _, subs, err := alice.s.RequestInbox(w.ctx, r.Link.ID); err != nil || len(subs) != 0 {
		t.Fatalf("inbox after import: %d %v", len(subs), err)
	}
}
