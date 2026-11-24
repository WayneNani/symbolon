package api_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/server/internal/api"
)

// Email confirmation of share and request links at the API (spec/18 §10): the code requests, the code checks of
// open and submit, the switch MC-16 and the codes the pages explain.

func mailShare(t *testing.T, views uint64, password string) *sharelink.Share {
	t.Helper()
	now := uint64(time.Now().Unix())
	s, err := sharelink.Create(shareContent, sharelink.Options{Password: password, Created: now, Expires: now + 86400,
		MaxViews: views, Email: "jo@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func createMailReq(s *sharelink.Share) *connect.Request[symbolonv1.CreateShareLinkRequest] {
	r := createReq(s)
	r.Msg.Mail = s.Mail
	return r
}

func mailRequest(t *testing.T, max uint64) *requestlink.Request {
	t.Helper()
	now := uint64(time.Now().Unix())
	r, err := requestlink.Create(requestlink.Options{Purpose: "API-Schlüssel", Fields: []requestlink.Field{{Name: "Schlüssel"}},
		Created: now, Expires: now + 86400, MaxSubmissions: max, Email: "jo@example.net"}, requestOwner)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func createMailRequestReq(r *requestlink.Request) *connect.Request[symbolonv1.CreateRequestLinkRequest] {
	c := createRequestReq(r)
	c.Msg.Mail = r.Mail
	return c
}

func shareCodeReq(t *testing.T, s *sharelink.Share, password string) *connect.Request[symbolonv1.SendShareLinkCodeRequest] {
	o, err := sharelink.NewOpener(s.Link, password)
	if err != nil {
		t.Fatal(err)
	}
	return req(&symbolonv1.SendShareLinkCodeRequest{Id: s.Link.ID[:], Access: o.Access(), MailKey: o.MailKey()})
}

func requestCodeReq(t *testing.T, r *requestlink.Request) *connect.Request[symbolonv1.SendRequestLinkCodeRequest] {
	s := submitterOf(t, r, "")
	return req(&symbolonv1.SendRequestLinkCodeRequest{Id: r.Link.ID[:], Access: s.Access(), MailKey: s.MailKey()})
}

// mailed reads the newest queued code of a link and opens its sealed address with the key the page sent, as the
// mailer does.
func (e *env) mailed(link [16]byte, kind byte) (code, address string) {
	e.t.Helper()
	var sealed, key []byte
	err := e.db.Admin.QueryRow(context.Background(), `select code, sealed, mail_key from app.mail_jobs
	    where link_id = $1 and sealed is not null order by id desc limit 1`, link).Scan(&code, &sealed, &key)
	if err != nil {
		e.t.Fatal(err)
	}
	address, err = mailconfirm.Open(key, kind, link, sealed)
	if err != nil {
		e.t.Fatal(err)
	}
	return code, address
}

// mailCalls are the access-matrix rows of the code requests (server/README.md).
func mailCalls(t *testing.T, owner *client) map[string]call {
	ctx := context.Background()
	return map[string]call{
		"SendShareLinkCode for an owner's share link with email": {"symbolon.v1.ShareLinkService.SendShareLinkCode", func(ctx2 context.Context, p *client) error {
			s := mailShare(t, 1, "")
			must(owner.links.CreateShareLink(ctx, createMailReq(s)))
			_, err := p.links.SendShareLinkCode(ctx2, shareCodeReq(t, s, ""))
			return err
		}},
		"SendRequestLinkCode for an owner's request link with email": {"symbolon.v1.RequestLinkService.SendRequestLinkCode", func(ctx2 context.Context, p *client) error {
			r := mailRequest(t, 1)
			must(owner.rlinks.CreateRequestLink(ctx, createMailRequestReq(r)))
			_, err := p.rlinks.SendRequestLinkCode(ctx2, requestCodeReq(t, r))
			return err
		}},
	}
}

func codeOf(err error) connect.Code { return connect.CodeOf(err) }

// TestShareLinkMailFlow: the recipient asks for a code, the queue holds it for the sealed address, the open needs it
// and uses it; wrong and missing codes are Unauthenticated; limits are ResourceExhausted.
func TestShareLinkMailFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, anon := e.signUp("alice"), e.anonymous()
	s := mailShare(t, 2, "zweiter Kanal")
	must(alice.links.CreateShareLink(ctx, createMailReq(s)))
	o, err := sharelink.NewOpener(s.Link, "zweiter Kanal")
	if err != nil {
		t.Fatal(err)
	}
	open := func(c string) error {
		_, err := anon.links.OpenShareLink(ctx, req(&symbolonv1.OpenShareLinkRequest{Id: s.Link.ID[:], Access: o.Access(), Code: c}))
		return err
	}
	if err := open(""); codeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("open without code: %v", err)
	}
	must(anon.links.SendShareLinkCode(ctx, shareCodeReq(t, s, "zweiter Kanal")))
	c, address := e.mailed(s.Link.ID, mailconfirm.KindShare)
	if address != "jo@example.net" || mailconfirm.CheckCode(c) != nil {
		t.Fatalf("queued %q for %q", c, address)
	}
	if _, err := anon.links.SendShareLinkCode(ctx, shareCodeReq(t, s, "zweiter Kanal")); codeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("second code within 60 s: %v", err)
	}
	if _, err := anon.links.SendShareLinkCode(ctx, shareCodeReq(t, s, "falsch")); codeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("code with a wrong password: %v", err)
	}
	wrong := "000000"
	if c == wrong {
		wrong = "111111"
	}
	if err := open(wrong); codeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("wrong code: %v", err)
	}
	res, err := anon.links.OpenShareLink(ctx, req(&symbolonv1.OpenShareLinkRequest{Id: s.Link.ID[:], Access: o.Access(), Code: c}))
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := o.Open(res.Msg.GetMeta(), res.Msg.GetBlob()); err != nil || got.Title != shareContent.Title {
		t.Fatalf("opened %+v %v", got, err)
	}
	if err := open(c); codeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("used code: %v", err)
	}
	list := must(alice.links.ListShareLinks(ctx, req(&symbolonv1.ListShareLinksRequest{})))
	if l := list.Msg.GetLinks()[0]; !l.GetEmail() || l.GetCodesSent() != 1 || l.GetCodeFailures() != 1 {
		t.Fatalf("owner's list %+v", l)
	}

	// a code for a share without email, a code with a share without email
	plain := newShareLink(t, 1, "")
	must(alice.links.CreateShareLink(ctx, createReq(plain)))
	if _, err := anon.links.SendShareLinkCode(ctx, req(&symbolonv1.SendShareLinkCodeRequest{Id: plain.Link.ID[:],
		Access: accessOf(t, plain, ""), MailKey: randBytes(32)})); codeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("code for a share without email: %v", err)
	}
	if _, err := anon.links.OpenShareLink(ctx, req(&symbolonv1.OpenShareLinkRequest{Id: plain.Link.ID[:],
		Access: accessOf(t, plain, ""), Code: "123456"})); codeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("code for a share without email: %v", err)
	}
	if _, err := anon.links.OpenShareLink(ctx, req(&symbolonv1.OpenShareLinkRequest{Id: plain.Link.ID[:],
		Access: accessOf(t, plain, ""), Code: "12345"})); codeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("malformed code: %v", err)
	}
	if _, err := anon.links.SendShareLinkCode(ctx, req(&symbolonv1.SendShareLinkCodeRequest{Id: randBytes(16),
		Access: randBytes(32), MailKey: randBytes(32)})); codeOf(err) != connect.CodeNotFound {
		t.Fatalf("code for an unknown share: %v", err)
	}
	if _, err := alice.links.CreateShareLink(ctx, req(&symbolonv1.CreateShareLinkRequest{Id: s.Link.ID[:], Meta: s.Meta,
		Blob: s.Blob, Verifier: s.Verifier[:], Mail: randBytes(100)})); codeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("sealed address of the wrong size: %v", err)
	}
}

// TestShareLinkMailHTTP: the page sees 401 for a missing or wrong code (spec/18 §10.6) over the Connect JSON protocol.
func TestShareLinkMailHTTP(t *testing.T) {
	e := newEnv(t)
	alice := e.signUp("alice")
	s := mailShare(t, 1, "")
	must(alice.links.CreateShareLink(context.Background(), createMailReq(s)))
	o, _ := sharelink.NewOpener(s.Link, "")
	enc := base64.StdEncoding.EncodeToString
	body := `{"id":"` + enc(s.Link.ID[:]) + `","access":"` + enc(o.Access()) + `","code":"123456"}`
	r, err := http.NewRequest(http.MethodPost, e.srv.URL+api.OpenShareLinkProcedure, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestRequestLinkMailFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, anon := e.signUp("alice"), e.anonymous()
	r := mailRequest(t, 1)
	must(alice.rlinks.CreateRequestLink(ctx, createMailRequestReq(r)))
	s := submitterOf(t, r, "")
	if _, err := anon.rlinks.OpenRequestLink(ctx, req(&symbolonv1.OpenRequestLinkRequest{Id: r.Link.ID[:], Access: s.Access()})); codeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("open without code: %v", err)
	}
	must(anon.rlinks.SendRequestLinkCode(ctx, requestCodeReq(t, r)))
	c, address := e.mailed(r.Link.ID, mailconfirm.KindRequest)
	if address != "jo@example.net" {
		t.Fatalf("queued for %q", address)
	}
	res := must(anon.rlinks.OpenRequestLink(ctx, req(&symbolonv1.OpenRequestLinkRequest{Id: r.Link.ID[:], Access: s.Access(), Code: c})))
	if _, _, err := s.Open(res.Msg.GetTerms(), res.Msg.GetBlob()); err != nil {
		t.Fatal(err)
	}
	enc, ct, err := s.Seal([]string{"geheim"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anon.rlinks.SubmitRequestLink(ctx, req(&symbolonv1.SubmitRequestLinkRequest{Id: r.Link.ID[:],
		Access: s.Access(), Enc: enc, Ct: ct})); codeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("submit without code: %v", err)
	}
	must(anon.rlinks.SubmitRequestLink(ctx, req(&symbolonv1.SubmitRequestLinkRequest{Id: r.Link.ID[:], Access: s.Access(),
		Code: c, Enc: enc, Ct: ct})))
	list := must(alice.rlinks.ListRequestLinks(ctx, req(&symbolonv1.ListRequestLinksRequest{})))
	if l := list.Msg.GetLinks()[0]; !l.GetEmail() || l.GetCodesSent() != 1 || l.GetSubmissions() != 1 {
		t.Fatalf("owner's list %+v", l)
	}
	if _, err := anon.rlinks.SendRequestLinkCode(ctx, requestCodeReq(t, r)); codeOf(err) != connect.CodeNotFound {
		t.Fatalf("code for a used request: %v", err)
	}
}

// TestMailConfirmOff: without SYMBOLON_MAIL_CONFIRM a link with email is refused and no code is sent (MC-16).
func TestMailConfirmOff(t *testing.T) {
	e := newEnvWith(t, func(c *api.Config) { c.MailConfirm = false })
	ctx := context.Background()
	alice, anon := e.signUp("alice"), e.anonymous()
	s := mailShare(t, 1, "")
	if _, err := alice.links.CreateShareLink(ctx, createMailReq(s)); codeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("share with email: %v", err)
	}
	r := mailRequest(t, 1)
	if _, err := alice.rlinks.CreateRequestLink(ctx, createMailRequestReq(r)); codeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("request with email: %v", err)
	}
	plain := newShareLink(t, 1, "")
	must(alice.links.CreateShareLink(ctx, createReq(plain)))
	if _, err := anon.links.SendShareLinkCode(ctx, req(&symbolonv1.SendShareLinkCodeRequest{Id: plain.Link.ID[:],
		Access: accessOf(t, plain, ""), MailKey: randBytes(32)})); codeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("share code: %v", err)
	}
	if _, err := anon.rlinks.SendRequestLinkCode(ctx, req(&symbolonv1.SendRequestLinkCodeRequest{Id: randBytes(16),
		Access: randBytes(32), MailKey: randBytes(32)})); codeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("request code: %v", err)
	}
	var n int
	if err := e.db.Admin.QueryRow(ctx, "select count(*) from app.mail_jobs").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d jobs queued: %v", n, err)
	}
}
