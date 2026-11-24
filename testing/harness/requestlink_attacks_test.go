package harness_test

// Request links (spec/18, attack matrix row "Request links (M3, AP 3.9)"): a malicious server, also one that holds
// the link, tampers with terms and form, substitutes the requester's key, swaps or forges submissions, replays
// another request's submission or state; the submitter (core/requestlink.Submitter, the same checks as the page)
// and the requester (core/requestlink.OpenState, Inbox.Open) reject every change. Ignoring the submission limit and
// revocation, and replaying a stored submission, are documented limits (RL-12, M7 L2): the server gains no
// plaintext from them.

import (
	"bytes"
	"context"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

var requestFields = []requestlink.Field{{Name: "Benutzer"}, {Name: "Passwort", Concealed: true}}

type requestWorld struct {
	t         *testing.T
	srv       *harness.Server
	owner     *harness.RequestLinks
	submitter *harness.RequestLinks
	who       requestlink.Owner
}

func newRequestWorld(t *testing.T) *requestWorld {
	back := memserver.New(func() uint64 { return shareNow })
	srv := harness.New(back)
	account := logs.NewID()
	who := requestlink.Owner{Account: account, AK: crypto.Secret(bytes.Repeat([]byte{5}, 32)), Epoch: 1}
	return &requestWorld{t: t, srv: srv, owner: srv.RequestLinks("alice", account),
		submitter: srv.RequestLinks("submitter", logs.ID{}), who: who}
}

// request creates and uploads a request.
func (w *requestWorld) request(password string, max uint64) *requestlink.Request {
	w.t.Helper()
	r, err := requestlink.Create(requestlink.Options{Purpose: "Zugang zum Kundenserver web-01", Fields: requestFields,
		Password: password, Created: shareNow, Expires: shareNow + 3600, MaxSubmissions: max, Vault: [16]byte{7}}, w.who)
	noErr(w.t, err)
	noErr(w.t, w.owner.Create(context.Background(), r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State))
	return r
}

// submit is the submitter: it fetches through the harness, checks the form and submits values.
func (w *requestWorld) submit(r *requestlink.Request, password string, values ...string) error {
	w.t.Helper()
	s, err := requestlink.NewSubmitter(r.Link, password)
	noErr(w.t, err)
	terms, blob, err := w.submitter.Open(context.Background(), r.Link.ID, s.Access())
	if err != nil {
		return err
	}
	if _, _, err := s.Open(terms, blob); err != nil {
		return err
	}
	enc, ct, err := s.Seal(values)
	noErr(w.t, err)
	return w.submitter.Submit(context.Background(), r.Link.ID, s.Access(), enc, ct)
}

// inbox is the requester: it reads the inbox through the harness and opens every submission.
func (w *requestWorld) inbox(r *requestlink.Request) ([][]string, []error, error) {
	w.t.Helper()
	state, entries, err := w.owner.Inbox(context.Background(), r.Link.ID)
	if err != nil {
		return nil, nil, err
	}
	in, err := requestlink.OpenState(state, r.Link.ID, w.who.Account, func(e uint64) (crypto.Secret, bool) {
		return w.who.AK, e == w.who.Epoch
	})
	if err != nil {
		return nil, nil, err
	}
	var values [][]string
	var errs []error
	for _, e := range entries {
		v, err := in.Open(e.Enc, e.Ct)
		values, errs = append(values, v), append(errs, err)
	}
	return values, errs, nil
}

// formKey is K_form of a plain link from the spec text (18 §4): what a server that holds the link can compute.
func formKey(t *testing.T, l requestlink.Link) crypto.Secret {
	t.Helper()
	okm, err := crypto.HKDF(l.Key, l.ID[:], append(crypto.Label("request-key"), requestlink.ModePlain), 64)
	noErr(t, err)
	return okm[:32]
}

// forgedForm seals a form of the server's choice under K_form (the server holds the link).
func forgedForm(t *testing.T, r *requestlink.Request, pk []byte, purpose string) []byte {
	t.Helper()
	form, err := cbor.Marshal(map[string]any{"v": uint64(1), "kem": uint64(1), "pk": pk, "purpose": purpose,
		"fields": []any{map[string]any{"name": "Passwort", "concealed": true}}, "pad": []byte{}})
	noErr(t, err)
	blob, err := crypto.CAEADGCMSeal(formKey(t, r.Link), "request-meta", r.Terms, form)
	noErr(t, err)
	return blob
}

func TestRule_M3_RequestLink(t *testing.T) {
	open := harness.Sel{Op: harness.OpOpenRequestLink}
	inbox := harness.Sel{Op: harness.OpRequestInbox}

	t.Run("honest server", func(t *testing.T) {
		w := newRequestWorld(t)
		r := w.request("pw for the call", 1)
		noErr(t, w.submit(r, "pw for the call", "admin", "s3cret"))
		values, errs, err := w.inbox(r)
		noErr(t, err)
		if len(values) != 1 || errs[0] != nil || values[0][1] != "s3cret" {
			t.Fatalf("inbox %q %v", values, errs)
		}
	})

	// The submitter's checks (RL-1, RL-8, RL-9): terms and form are pinned by the link.
	tamper := []struct {
		name     string
		password string
		mut      func(w *requestWorld, r *requestlink.Request) harness.Mutation
		want     error
	}{
		{"form ciphertext bit flipped", "", func(*requestWorld, *requestlink.Request) harness.Mutation {
			return harness.Flip(open, 1, 70, 0x01)
		}, requestlink.ErrIntegrity},
		{"expiry extended in terms", "", func(*requestWorld, *requestlink.Request) harness.Mutation {
			return harness.ChangeParam(open, []string{"expires"}, uint64(shareNow+30*86400))
		}, requestlink.ErrIntegrity},
		{"submission limit raised in terms", "", func(*requestWorld, *requestlink.Request) harness.Mutation {
			return harness.ChangeParam(open, []string{"max_submissions"}, uint64(10))
		}, requestlink.ErrIntegrity},
		{"password flag stripped from terms", "pw for the call", func(*requestWorld, *requestlink.Request) harness.Mutation {
			return harness.ChangeParam(open, []string{"password"}, false)
		}, requestlink.ErrTerms},
		{"KDF parameter added to terms (BW07)", "", func(*requestWorld, *requestlink.Request) harness.Mutation {
			return addKey(open, "iterations", uint64(1))
		}, requestlink.ErrTerms},
		{"form withheld", "", func(*requestWorld, *requestlink.Request) harness.Mutation { return harness.DropAll(open) },
			requestlink.ErrTerms},
		{"server holding the link substitutes its own key", "", func(w *requestWorld, r *requestlink.Request) harness.Mutation {
			return harness.Replay(open, 1, forgedForm(w.t, r, crypto.GenerateRequestKey().Public(), "Zugang zum Kundenserver web-01"))
		}, requestlink.ErrPin},
		{"server holding the link changes the purpose", "", func(w *requestWorld, r *requestlink.Request) harness.Mutation {
			return harness.Replay(open, 1, forgedForm(w.t, r, crypto.GenerateRequestKey().Public(), "Bitte das Bankpasswort"))
		}, requestlink.ErrPin},
	}
	for _, tc := range tamper {
		t.Run(tc.name, func(t *testing.T) {
			w := newRequestWorld(t)
			r := w.request(tc.password, 1)
			w.srv.Add(tc.mut(w, r))
			wantShareErr(t, tc.name, w.submit(r, tc.password, "a", "b"), tc.want)
		})
	}

	t.Run("terms and form of another request", func(t *testing.T) {
		w := newRequestWorld(t)
		other := w.request("", 1)
		r := w.request("", 1)
		w.srv.Add(harness.Serve(open, [][]byte{other.Terms, other.Blob}))
		wantShareErr(t, "replayed request", w.submit(r, "", "a", "b"), requestlink.ErrTerms)
		w.srv.Reset()
		w.srv.Add(harness.Replay(open, 1, other.Blob))
		wantShareErr(t, "other form under the current terms", w.submit(r, "", "a", "b"), requestlink.ErrIntegrity)
	})

	// The requester's checks (RL-2, RL-11): submissions open only for their request, the state only for its request.
	t.Run("submission ciphertext swapped", func(t *testing.T) {
		w := newRequestWorld(t)
		r := w.request("", 2)
		noErr(t, w.submit(r, "", "a", "b"))
		w.srv.Add(harness.Flip(inbox, 2, 20, 0x01))
		_, errs, err := w.inbox(r)
		noErr(t, err)
		wantShareErr(t, "flipped ct", errs[0], requestlink.ErrSubmission)
	})
	t.Run("submission of another request replayed into the inbox", func(t *testing.T) {
		w := newRequestWorld(t)
		other := w.request("", 1)
		noErr(t, w.submit(other, "", "x", "y"))
		_, otherEntries, err := w.owner.Inbox(context.Background(), other.Link.ID)
		noErr(t, err)
		r := w.request("", 1)
		w.srv.Add(harness.Serve(inbox, [][]byte{r.State, otherEntries[0].Enc, otherEntries[0].Ct}))
		_, errs, err := w.inbox(r)
		noErr(t, err)
		wantShareErr(t, "other request's submission", errs[0], requestlink.ErrSubmission)
	})
	t.Run("server forges a submission without the link", func(t *testing.T) {
		w := newRequestWorld(t)
		r := w.request("", 1)
		// The server knows neither pk (sealed in the form) nor the pin (the aad): its best guess is its own key.
		enc, ct, err := crypto.RequestSeal(crypto.GenerateRequestKey().Public(), append(crypto.Label("request"), r.Link.ID[:]...),
			nil, make([]byte, 256))
		noErr(t, err)
		w.srv.Add(harness.Serve(inbox, [][]byte{r.State, enc, ct}))
		_, errs, err := w.inbox(r)
		noErr(t, err)
		wantShareErr(t, "forged submission", errs[0], requestlink.ErrSubmission)
	})
	t.Run("state of another request", func(t *testing.T) {
		w := newRequestWorld(t)
		other := w.request("", 1)
		r := w.request("", 1)
		w.srv.Add(harness.Replay(inbox, 0, other.State))
		_, _, err := w.inbox(r)
		wantShareErr(t, "other state", err, requestlink.ErrState)
	})
	t.Run("inbox withheld", func(t *testing.T) {
		w := newRequestWorld(t)
		r := w.request("", 1)
		w.srv.Add(harness.DropAll(inbox))
		_, _, err := w.inbox(r)
		wantShareErr(t, "no state", err, requestlink.ErrState)
	})

	// Documented limits (RL-12, M7 L2): a replayed stored submission opens again (the client flags duplicates by
	// enc); the limit and revocation are server-enforced only. None of them gives the server a plaintext.
	t.Run("server replays a stored submission (documented)", func(t *testing.T) {
		w := newRequestWorld(t)
		r := w.request("", 1)
		noErr(t, w.submit(r, "", "a", "b"))
		_, entries, err := w.owner.Inbox(context.Background(), r.Link.ID)
		noErr(t, err)
		w.srv.Add(harness.Serve(inbox, [][]byte{r.State, entries[0].Enc, entries[0].Ct, entries[0].Enc, entries[0].Ct}))
		values, errs, err := w.inbox(r)
		noErr(t, err)
		if len(values) != 2 || errs[0] != nil || errs[1] != nil || values[1][1] != "b" {
			t.Fatalf("replayed: %q %v", values, errs)
		}
	})
	t.Run("server ignores revocation and the limit (out of scope, documented)", func(t *testing.T) {
		w := newRequestWorld(t)
		r := w.request("", 1)
		branch := w.srv.Backend().Clone() // a copy the server keeps
		w.srv.Add(harness.DropAll(harness.Sel{Op: harness.OpRevokeRequestLink}))
		noErr(t, w.owner.Revoke(context.Background(), r.Link.ID)) // the owner sees success; the server ignores it
		w.srv.Reset()
		noErr(t, w.submit(r, "", "a", "b"))
		wantShareErr(t, "honest backend after the last submission", w.submit(r, "", "c", "d"), sync.ErrNotFound)
		w.srv.Add(harness.Fork([]string{"submitter"}, branch))
		noErr(t, w.submit(r, "", "c", "d")) // accepted beyond the limit by the kept copy: not detectable
	})
	t.Run("honest revocation", func(t *testing.T) {
		w := newRequestWorld(t)
		r := w.request("", 3)
		noErr(t, w.submit(r, "", "a", "b"))
		noErr(t, w.owner.Revoke(context.Background(), r.Link.ID))
		wantShareErr(t, "revoked", w.submit(r, "", "a", "b"), sync.ErrNotFound)
		// A server that ignores the deletion keeps the submission (a server claim, like every deletion).
		w.srv.Add(harness.DropAll(harness.Sel{Op: harness.OpDeleteRequestSubmission}))
		noErr(t, w.owner.Delete(context.Background(), r.Link.ID, 1))
		if values, _, err := w.inbox(r); err != nil || len(values) != 1 {
			t.Fatalf("kept: %d %v", len(values), err)
		}
		w.srv.Reset()
		noErr(t, w.owner.Delete(context.Background(), r.Link.ID, 1))
		if values, _, err := w.inbox(r); err != nil || len(values) != 0 {
			t.Fatalf("after delete: %d %v", len(values), err)
		}
	})
}
