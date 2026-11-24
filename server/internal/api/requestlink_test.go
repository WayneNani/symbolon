package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
)

var requestOwner = requestlink.Owner{AK: crypto.Secret(bytes.Repeat([]byte{7}, 32)), Epoch: 1}

// newRequestLink creates a request (core/requestlink) valid for a day.
func newRequestLink(t *testing.T, max uint64, password string) *requestlink.Request {
	t.Helper()
	now := uint64(time.Now().Unix())
	r, err := requestlink.Create(requestlink.Options{Purpose: "API-Schlüssel für web-01",
		Fields: []requestlink.Field{{Name: "Schlüssel", Concealed: true}}, Password: password, Created: now,
		Expires: now + 86400, MaxSubmissions: max}, requestOwner)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func createRequestReq(r *requestlink.Request) *connect.Request[symbolonv1.CreateRequestLinkRequest] {
	return req(&symbolonv1.CreateRequestLinkRequest{Id: r.Link.ID[:], Terms: r.Terms, Blob: r.Blob,
		Verifier: r.Verifier[:], State: r.State})
}

func submitterOf(t *testing.T, r *requestlink.Request, password string) *requestlink.Submitter {
	t.Helper()
	s, err := requestlink.NewSubmitter(r.Link, password)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func openRequestReq(t *testing.T, r *requestlink.Request, password string) *connect.Request[symbolonv1.OpenRequestLinkRequest] {
	return req(&symbolonv1.OpenRequestLinkRequest{Id: r.Link.ID[:], Access: submitterOf(t, r, password).Access()})
}

// submitReq opens the request as the page would (with the stored terms and form) and seals value.
func submitReq(t *testing.T, r *requestlink.Request, password, value string) *connect.Request[symbolonv1.SubmitRequestLinkRequest] {
	t.Helper()
	s := submitterOf(t, r, password)
	if _, _, err := s.Open(r.Terms, r.Blob); err != nil {
		t.Fatal(err)
	}
	enc, ct, err := s.Seal([]string{value})
	if err != nil {
		t.Fatal(err)
	}
	return req(&symbolonv1.SubmitRequestLinkRequest{Id: r.Link.ID[:], Access: s.Access(), Enc: enc, Ct: ct})
}

// requestLinkCalls are the access-matrix rows of RequestLinkService (server/README.md).
func requestLinkCalls(t *testing.T, owner *client) map[string]call {
	ctx := context.Background()
	revocable := newRequestLink(t, 1, "")
	must(owner.rlinks.CreateRequestLink(ctx, createRequestReq(revocable)))
	created := func() *requestlink.Request {
		r := newRequestLink(t, 1, "")
		must(owner.rlinks.CreateRequestLink(ctx, createRequestReq(r)))
		return r
	}
	return map[string]call{
		"CreateRequestLink for the own account": {"symbolon.v1.RequestLinkService.CreateRequestLink", func(ctx context.Context, p *client) error {
			_, err := p.rlinks.CreateRequestLink(ctx, createRequestReq(newRequestLink(t, 1, "")))
			return err
		}},
		"ListRequestLinks of the own account": {"symbolon.v1.RequestLinkService.ListRequestLinks", func(ctx context.Context, p *client) error {
			_, err := p.rlinks.ListRequestLinks(ctx, req(&symbolonv1.ListRequestLinksRequest{}))
			return err
		}},
		"GetRequestInbox of an owner's request link": {"symbolon.v1.RequestLinkService.GetRequestInbox", func(ctx context.Context, p *client) error {
			_, err := p.rlinks.GetRequestInbox(ctx, req(&symbolonv1.GetRequestInboxRequest{Id: revocable.Link.ID[:]}))
			return err
		}},
		"DeleteRequestSubmission of an owner's submission": {"symbolon.v1.RequestLinkService.DeleteRequestSubmission", func(ctx context.Context, p *client) error {
			r := created()
			must(owner.rlinks.SubmitRequestLink(ctx, submitReq(t, r, "", "x")))
			_, err := p.rlinks.DeleteRequestSubmission(ctx, req(&symbolonv1.DeleteRequestSubmissionRequest{Id: r.Link.ID[:], Seq: 1}))
			return err
		}},
		"RevokeRequestLink of an owner's request link": {"symbolon.v1.RequestLinkService.RevokeRequestLink", func(ctx context.Context, p *client) error {
			_, err := p.rlinks.RevokeRequestLink(ctx, req(&symbolonv1.RevokeRequestLinkRequest{Id: revocable.Link.ID[:]}))
			return err
		}},
		"OpenRequestLink of an owner's request link with its access secret": {"symbolon.v1.RequestLinkService.OpenRequestLink", func(ctx context.Context, p *client) error {
			_, err := p.rlinks.OpenRequestLink(ctx, openRequestReq(t, created(), ""))
			return err
		}},
		"SubmitRequestLink to an owner's request link with its access secret": {"symbolon.v1.RequestLinkService.SubmitRequestLink", func(ctx context.Context, p *client) error {
			_, err := p.rlinks.SubmitRequestLink(ctx, submitReq(t, created(), "", "x"))
			return err
		}},
	}
}

// TestRequestLinkFlow: a request is created and listed; an anonymous submitter fetches terms and form, checks the
// pin and submits; the owner reads the inbox and opens the submission with its state; the last allowed submission
// ends the request; wrong access secrets are counted (spec/18 §7).
func TestRequestLinkFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, anon := e.signUp("alice"), e.anonymous()

	r := newRequestLink(t, 2, "pw for the call")
	must(alice.rlinks.CreateRequestLink(ctx, createRequestReq(r)))
	_, err := alice.rlinks.CreateRequestLink(ctx, createRequestReq(r))
	expect(t, "same id twice", err, connect.CodeAborted)

	_, err = anon.rlinks.OpenRequestLink(ctx, openRequestReq(t, r, "wrong pw"))
	expect(t, "wrong password", err, connect.CodePermissionDenied)
	res := must(anon.rlinks.OpenRequestLink(ctx, openRequestReq(t, r, "pw for the call")))
	s := submitterOf(t, r, "pw for the call")
	terms, form, err := s.Open(res.Msg.GetTerms(), res.Msg.GetBlob())
	if err != nil || terms.MaxSubmissions != 2 || form.Fields[0].Name != "Schlüssel" {
		t.Fatalf("submitter: %+v %v", form, err)
	}
	enc, ct, err := s.Seal([]string{"sk-live-1234"})
	if err != nil {
		t.Fatal(err)
	}
	must(anon.rlinks.SubmitRequestLink(ctx, req(&symbolonv1.SubmitRequestLinkRequest{Id: r.Link.ID[:], Access: s.Access(),
		Enc: enc, Ct: ct})))
	must(anon.rlinks.SubmitRequestLink(ctx, submitReq(t, r, "pw for the call", "second")))
	_, err = anon.rlinks.SubmitRequestLink(ctx, submitReq(t, r, "pw for the call", "third"))
	expect(t, "third submission to a two-shot request", err, connect.CodeNotFound)
	_, err = anon.rlinks.SubmitRequestLink(ctx, req(&symbolonv1.SubmitRequestLinkRequest{Id: r.Link.ID[:],
		Access: s.Access(), Enc: enc, Ct: ct[:100]}))
	expect(t, "short ciphertext", err, connect.CodeInvalidArgument)

	list := must(alice.rlinks.ListRequestLinks(ctx, req(&symbolonv1.ListRequestLinksRequest{PageSize: 10})))
	if len(list.Msg.GetLinks()) != 1 || list.Msg.GetHasMore() {
		t.Fatalf("list: %v", list.Msg)
	}
	l := list.Msg.GetLinks()[0]
	if !bytes.Equal(l.GetId(), r.Link.ID[:]) || l.GetState() != symbolonv1.RequestLinkState_REQUEST_LINK_STATE_USED ||
		l.GetSubmissions() != 2 || l.GetPending() != 2 || l.GetFailedAttempts() != 1 || l.GetMaxSubmissions() != 2 {
		t.Fatalf("listed request: %v", l)
	}
	if l.GetExpiresAt().AsTime().Unix() != int64(terms.Expires) {
		t.Fatal("enforced expiry differs from the terms")
	}

	// The owner's inbox: the state opens under AK, the first submission is what was submitted.
	inbox := must(alice.rlinks.GetRequestInbox(ctx, req(&symbolonv1.GetRequestInboxRequest{Id: r.Link.ID[:]})))
	in, err := requestlink.OpenState(inbox.Msg.GetState(), r.Link.ID, requestOwner.Account, func(uint64) (crypto.Secret, bool) {
		return requestOwner.AK, true
	})
	if err != nil {
		t.Fatal(err)
	}
	subs := inbox.Msg.GetSubmissions()
	if len(subs) != 2 || subs[0].GetSeq() != 1 || subs[1].GetSeq() != 2 {
		t.Fatalf("submissions: %v", subs)
	}
	values, err := in.Open(subs[0].GetEnc(), subs[0].GetCt())
	if err != nil || values[0] != "sk-live-1234" {
		t.Fatalf("opened: %q %v", values, err)
	}
	must(alice.rlinks.DeleteRequestSubmission(ctx, req(&symbolonv1.DeleteRequestSubmissionRequest{Id: r.Link.ID[:], Seq: 1})))
	_, err = alice.rlinks.DeleteRequestSubmission(ctx, req(&symbolonv1.DeleteRequestSubmissionRequest{Id: r.Link.ID[:], Seq: 1}))
	expect(t, "delete twice", err, connect.CodeNotFound)

	// Revocation by the owner only; bob cannot see, read or end alice's request.
	rv := newRequestLink(t, 1, "")
	must(alice.rlinks.CreateRequestLink(ctx, createRequestReq(rv)))
	bob := e.signUp("bob")
	_, err = bob.rlinks.RevokeRequestLink(ctx, req(&symbolonv1.RevokeRequestLinkRequest{Id: rv.Link.ID[:]}))
	expect(t, "bob revokes", err, connect.CodeNotFound)
	_, err = bob.rlinks.GetRequestInbox(ctx, req(&symbolonv1.GetRequestInboxRequest{Id: rv.Link.ID[:]}))
	expect(t, "bob reads the inbox", err, connect.CodeNotFound)
	must(alice.rlinks.RevokeRequestLink(ctx, req(&symbolonv1.RevokeRequestLinkRequest{Id: rv.Link.ID[:]})))
	_, err = anon.rlinks.OpenRequestLink(ctx, openRequestReq(t, rv, ""))
	expect(t, "open a revoked request", err, connect.CodeNotFound)
	if n := len(must(bob.rlinks.ListRequestLinks(ctx, req(&symbolonv1.ListRequestLinksRequest{}))).Msg.GetLinks()); n != 0 {
		t.Fatalf("bob lists %d requests", n)
	}
	page := must(alice.rlinks.ListRequestLinks(ctx, req(&symbolonv1.ListRequestLinksRequest{PageSize: 1})))
	if len(page.Msg.GetLinks()) != 1 || !page.Msg.GetHasMore() {
		t.Fatalf("paging: %v", page.Msg)
	}
	rest := must(alice.rlinks.ListRequestLinks(ctx, req(&symbolonv1.ListRequestLinksRequest{AfterId: page.Msg.GetLinks()[0].GetId()})))
	if len(rest.Msg.GetLinks()) != 1 || rest.Msg.GetHasMore() {
		t.Fatalf("second page: %v", rest.Msg)
	}
	states := map[symbolonv1.RequestLinkState]bool{}
	for _, x := range append(page.Msg.GetLinks(), rest.Msg.GetLinks()...) {
		states[x.GetState()] = true
	}
	if !states[symbolonv1.RequestLinkState_REQUEST_LINK_STATE_REVOKED] {
		t.Fatalf("states: %v", states)
	}
}

// TestRequestLinkCreateRejectsTerms: the server takes the enforced expiry and limit from the terms, so terms that
// do not parse, name another id or expire too late are refused (RL-10).
func TestRequestLinkCreateRejectsTerms(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	r := newRequestLink(t, 1, "")
	other := newRequestLink(t, 1, "")
	now := uint64(time.Now().Unix())
	late, err := cbor.Marshal(requestlink.Terms{V: 1, ID: r.Link.ID[:], Created: now + 3*86400, Expires: now + 32*86400,
		MaxSubmissions: 1})
	if err != nil {
		t.Fatal(err)
	}
	past, err := cbor.Marshal(requestlink.Terms{V: 1, ID: r.Link.ID[:], Created: now - 7200, Expires: now - 3600,
		MaxSubmissions: 1})
	if err != nil {
		t.Fatal(err)
	}
	for name, terms := range map[string][]byte{
		"garbage":         {0x01},
		"another id":      other.Terms,
		"beyond 30 days":  late,
		"already expired": past,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := alice.rlinks.CreateRequestLink(ctx, req(&symbolonv1.CreateRequestLinkRequest{Id: r.Link.ID[:],
				Terms: terms, Blob: r.Blob, Verifier: r.Verifier[:], State: r.State}))
			expect(t, name, err, connect.CodeInvalidArgument)
		})
	}
}

// TestRequestLinkJSONProtocol speaks to OpenRequestLink and SubmitRequestLink exactly like the submitter page:
// Connect unary over JSON with base64 bytes, no session, no cookies (spec/18 §8).
func TestRequestLinkJSONProtocol(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	r := newRequestLink(t, 1, "")
	must(alice.rlinks.CreateRequestLink(ctx, createRequestReq(r)))
	b64 := base64.StdEncoding.EncodeToString
	post := func(path string, body map[string]string) (int, []byte) {
		raw, _ := json.Marshal(body)
		hr, err := http.NewRequestWithContext(ctx, http.MethodPost, e.srv.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		hr.Header.Set("Content-Type", "application/json")
		hr.Header.Set("Connect-Protocol-Version", "1")
		res, err := http.DefaultClient.Do(hr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}
	s := submitterOf(t, r, "")
	code, b := post(api.OpenRequestLinkProcedure, map[string]string{"id": b64(r.Link.ID[:]), "access": b64(s.Access())})
	var got struct{ Terms, Blob string }
	if code != http.StatusOK || json.Unmarshal(b, &got) != nil {
		t.Fatalf("%d %s", code, b)
	}
	terms, _ := base64.StdEncoding.DecodeString(got.Terms)
	blob, _ := base64.StdEncoding.DecodeString(got.Blob)
	if _, _, err := s.Open(terms, blob); err != nil {
		t.Fatal(err)
	}
	enc, ct, err := s.Seal([]string{"v"})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]string{"id": b64(r.Link.ID[:]), "access": b64(s.Access()), "enc": b64(enc), "ct": b64(ct)}
	if code, b := post(api.SubmitRequestLinkProcedure, body); code != http.StatusOK || string(b) != "{}" {
		t.Fatalf("submit: %d %s", code, b)
	}
	if code, b := post(api.SubmitRequestLinkProcedure, body); code != http.StatusNotFound || !strings.Contains(string(b), `"not_found"`) {
		t.Fatalf("second submit: %d %s", code, b)
	}
}

// TestRequestLinkConfig: without RequestLinks the service is not mounted; ShareOpen also limits the two public
// calls of request links.
func TestRequestLinkConfig(t *testing.T) {
	off := newEnvWith(t, func(c *api.Config) { c.RequestLinks = false })
	res, err := http.Post(off.srv.URL+api.SubmitRequestLinkProcedure, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled service answers %d", res.StatusCode)
	}

	e := newEnvWith(t, func(c *api.Config) { c.ShareOpen = ratelimit.New(0.0001, 2) })
	ctx := context.Background()
	alice, anon := e.signUp("alice"), e.anonymous()
	r := newRequestLink(t, 5, "")
	must(alice.rlinks.CreateRequestLink(ctx, createRequestReq(r)))
	must(anon.rlinks.OpenRequestLink(ctx, openRequestReq(t, r, "")))
	must(anon.rlinks.SubmitRequestLink(ctx, submitReq(t, r, "", "x")))
	_, err = anon.rlinks.SubmitRequestLink(ctx, submitReq(t, r, "", "y"))
	expect(t, "submit beyond the burst", err, connect.CodeResourceExhausted)
	_, err = anon.rlinks.OpenRequestLink(ctx, openRequestReq(t, r, ""))
	expect(t, "open beyond the burst", err, connect.CodeResourceExhausted)
	_, err = alice.rlinks.ListRequestLinks(ctx, req(&symbolonv1.ListRequestLinksRequest{}))
	expect(t, "the owner's calls are not limited by ShareOpen", err, 0)
}

// TestRequestLinkStorageFailures: a broken table fails the request with Internal and returns nothing.
func TestRequestLinkStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, anon := e.signUp("alice"), e.anonymous()
	r := newRequestLink(t, 5, "")
	must(alice.rlinks.CreateRequestLink(ctx, createRequestReq(r)))
	must(anon.rlinks.SubmitRequestLink(ctx, submitReq(t, r, "", "x")))
	for name, tc := range map[string]struct {
		table, role string
		do          func() error
	}{
		"open": {"request_links", "app_owner", func() error {
			_, err := anon.rlinks.OpenRequestLink(ctx, openRequestReq(t, r, ""))
			return err
		}},
		"submit": {"request_links", "app_owner", func() error {
			_, err := anon.rlinks.SubmitRequestLink(ctx, submitReq(t, r, "", "y"))
			return err
		}},
		"list": {"request_links", "app_rw", func() error {
			_, err := alice.rlinks.ListRequestLinks(ctx, req(&symbolonv1.ListRequestLinksRequest{}))
			return err
		}},
		"inbox": {"request_submissions", "app_owner", func() error {
			_, err := alice.rlinks.GetRequestInbox(ctx, req(&symbolonv1.GetRequestInboxRequest{Id: r.Link.ID[:]}))
			return err
		}},
		"create": {"request_links", "app_owner", func() error {
			_, err := alice.rlinks.CreateRequestLink(ctx, createRequestReq(newRequestLink(t, 1, "")))
			return err
		}},
		"delete": {"request_submissions", "app_owner", func() error {
			_, err := alice.rlinks.DeleteRequestSubmission(ctx, req(&symbolonv1.DeleteRequestSubmissionRequest{Id: r.Link.ID[:], Seq: 1}))
			return err
		}},
		"revoke": {"request_links", "app_owner", func() error {
			_, err := alice.rlinks.RevokeRequestLink(ctx, req(&symbolonv1.RevokeRequestLinkRequest{Id: r.Link.ID[:]}))
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			restore := e.sabotage(tc.table, tc.role)
			err := tc.do()
			restore()
			expect(t, name, err, connect.CodeInternal)
		})
	}
}
