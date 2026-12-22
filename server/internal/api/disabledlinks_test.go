package api_test

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net/http"
	"slices"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// answer is everything a link page sees of a response, without the values that differ in every response.
type answer struct {
	status int
	header string // the names of the header fields
	body   string
}

// postPublic calls a public procedure as the link pages do (Connect unary over JSON, no session).
func (e *env) postPublic(t *testing.T, procedure string, m proto.Message) answer {
	t.Helper()
	body, err := protojson.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequest(http.MethodPost, e.srv.URL+procedure, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Connect-Protocol-Version", "1")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: res.StatusCode, body: string(b)}
	for _, k := range slices.Sorted(maps.Keys(res.Header)) {
		a.header += k + " "
	}
	return a
}

// publicCall is one public call on a link: the message for an id and an access secret, and the right secret.
type publicCall struct {
	name, procedure string
	id, access      []byte
	msg             func(id, access []byte) proto.Message
}

// shareCalls are the public calls on a share link; code is the current code of a share with email, else empty.
func shareCalls(t *testing.T, name string, s *sharelink.Share, password, code string) []publicCall {
	t.Helper()
	access := accessOf(t, s, password)
	calls := []publicCall{{name + ": open", api.OpenShareLinkProcedure, s.Link.ID[:], access,
		func(id, access []byte) proto.Message {
			return &symbolonv1.OpenShareLinkRequest{Id: id, Access: access, Code: code}
		}}}
	return append(calls, publicCall{name + ": code", api.SendShareLinkCodeProcedure, s.Link.ID[:], access,
		func(id, access []byte) proto.Message {
			return &symbolonv1.SendShareLinkCodeRequest{Id: id, Access: access, MailKey: make([]byte, 32)}
		}})
}

// requestCalls are the public calls on a request link, as shareCalls.
func requestCalls(t *testing.T, name string, r *requestlink.Request, password, code string) []publicCall {
	t.Helper()
	sub := submitReq(t, r, password, "geheim").Msg
	id, access := r.Link.ID[:], sub.GetAccess()
	return []publicCall{
		{name + ": open", api.OpenRequestLinkProcedure, id, access, func(id, access []byte) proto.Message {
			return &symbolonv1.OpenRequestLinkRequest{Id: id, Access: access, Code: code}
		}},
		{name + ": submit", api.SubmitRequestLinkProcedure, id, access, func(id, access []byte) proto.Message {
			return &symbolonv1.SubmitRequestLinkRequest{Id: id, Access: access, Code: code, Enc: sub.GetEnc(), Ct: sub.GetCt()}
		}},
		{name + ": code", api.SendRequestLinkCodeProcedure, id, access, func(id, access []byte) proto.Message {
			return &symbolonv1.SendRequestLinkCodeRequest{Id: id, Access: access, MailKey: make([]byte, 32)}
		}},
	}
}

// TestRule_SL20_RL21_DisabledAccount (spec/08 SL-20, spec/18 RL-21, OI-307): while an account is disabled, every
// public call on its share and request links, with and without password and email code, answers byte for byte as for
// an unknown link, also with a wrong password, and counts nothing; after the enable the links work with their
// counters unchanged.
func TestRule_SL20_RL21_DisabledAccount(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	op, err := store.OpenAdmin(ctx, e.db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = op.Close(ctx) }()

	// Every link allows two uses.
	links := func(owner *client) []publicCall {
		var calls []publicCall
		for _, pw := range []string{"", "zweiter Kanal"} {
			name := "without password"
			if pw != "" {
				name = "with password"
			}
			s, r := newShareLink(t, 2, pw), newRequestLink(t, 2, pw)
			must(owner.links.CreateShareLink(ctx, createReq(s)))
			must(owner.rlinks.CreateRequestLink(ctx, createRequestReq(r)))
			calls = append(calls, shareCalls(t, "share "+name, s, pw, "")...)
			calls = append(calls, requestCalls(t, "request "+name, r, pw, "")...)

			ms := mailShare(t, 2, pw)
			must(owner.links.CreateShareLink(ctx, createMailReq(ms)))
			must(e.anonymous().links.SendShareLinkCode(ctx, shareCodeReq(t, ms, pw)))
			c, _ := e.mailed(ms.Link.ID, mailconfirm.KindShare)
			calls = append(calls, shareCalls(t, "share with email "+name, ms, pw, c)...)
		}
		mr := mailRequest(t, 2)
		must(owner.rlinks.CreateRequestLink(ctx, createMailRequestReq(mr)))
		must(e.anonymous().rlinks.SendRequestLinkCode(ctx, requestCodeReq(t, mr)))
		c, _ := e.mailed(mr.Link.ID, mailconfirm.KindRequest)
		return append(calls, requestCalls(t, "request with email", mr, "", c)...)
	}
	mine, others := links(alice), links(bob)
	counters := func() string {
		var s string
		if err := e.db.Admin.QueryRow(ctx, `select jsonb_build_object(
		      's', (select jsonb_agg(to_jsonb(l) order by l.id) from app.share_links l),
		      'r', (select jsonb_agg(to_jsonb(l) order by l.id) from app.request_links l),
		      'n', (select count(*) from app.request_submissions), 'm', (select count(*) from app.mail_jobs),
		      'a', (select count(*) from app.audit_log))::text`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	works := func(what string, calls []publicCall) {
		t.Helper()
		for _, c := range calls {
			// A code request answers 200 or, within 60 s of the last code or without email, an error of its own; the
			// point here is that the link is known.
			if a := e.postPublic(t, c.procedure, c.msg(c.id, c.access)); a.status == http.StatusNotFound {
				t.Errorf("%s: %s: %+v", what, c.name, a)
			} else if a.status != http.StatusOK && c.procedure != api.SendShareLinkCodeProcedure &&
				c.procedure != api.SendRequestLinkCodeProcedure {
				t.Errorf("%s: %s: %+v", what, c.name, a)
			}
		}
	}

	if s, err := op.SetAccountDisabled(ctx, alice.account, true); err != nil || !s.Changed {
		t.Fatalf("disable: %+v %v", s, err)
	}
	before := counters()
	for _, c := range mine {
		unknown := e.postPublic(t, c.procedure, c.msg(randBytes(16), c.access))
		if unknown.status != http.StatusNotFound {
			t.Fatalf("%s of an unknown link: %+v", c.name, unknown)
		}
		if got := e.postPublic(t, c.procedure, c.msg(c.id, c.access)); got != unknown {
			t.Errorf("%s: %+v, unknown link %+v", c.name, got, unknown)
		}
		if got := e.postPublic(t, c.procedure, c.msg(c.id, randBytes(32))); got != unknown {
			t.Errorf("%s with a wrong secret: %+v, unknown link %+v", c.name, got, unknown)
		}
	}
	if after := counters(); after != before {
		t.Errorf("refused calls left traces\nbefore %s\nafter  %s", before, after)
	}
	works("another account", others)

	if s, err := op.SetAccountDisabled(ctx, alice.account, false); err != nil || !s.Changed {
		t.Fatalf("enable: %+v %v", s, err)
	}
	works("after the enable", mine)
}
