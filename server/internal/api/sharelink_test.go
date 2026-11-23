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
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
)

var shareContent = sharelink.Content{Title: "WLAN", Fields: []sharelink.Field{{Name: "Passwort", Value: "s3cret", Concealed: true}}}

// newShareLink creates a share (core/sharelink) valid for a day.
func newShareLink(t *testing.T, views uint64, password string) *sharelink.Share {
	t.Helper()
	now := uint64(time.Now().Unix())
	s, err := sharelink.Create(shareContent, sharelink.Options{Password: password, Created: now, Expires: now + 86400, MaxViews: views})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func createReq(s *sharelink.Share) *connect.Request[symbolonv1.CreateShareLinkRequest] {
	return req(&symbolonv1.CreateShareLinkRequest{Id: s.Link.ID[:], Meta: s.Meta, Blob: s.Blob, Verifier: s.Verifier[:]})
}

func accessOf(t *testing.T, s *sharelink.Share, password string) []byte {
	t.Helper()
	o, err := sharelink.NewOpener(s.Link, password)
	if err != nil {
		t.Fatal(err)
	}
	return o.Access()
}

func openReq(t *testing.T, s *sharelink.Share, password string) *connect.Request[symbolonv1.OpenShareLinkRequest] {
	return req(&symbolonv1.OpenShareLinkRequest{Id: s.Link.ID[:], Access: accessOf(t, s, password)})
}

// shareLinkCalls are the access-matrix rows of ShareLinkService (server/README.md).
func shareLinkCalls(t *testing.T, owner *client) map[string]call {
	ctx := context.Background()
	revocable := newShareLink(t, 1, "")
	must(owner.links.CreateShareLink(ctx, createReq(revocable)))
	return map[string]call{
		"CreateShareLink for the own account": {"symbolon.v1.ShareLinkService.CreateShareLink", func(ctx context.Context, p *client) error {
			_, err := p.links.CreateShareLink(ctx, createReq(newShareLink(t, 1, "")))
			return err
		}},
		"ListShareLinks of the own account": {"symbolon.v1.ShareLinkService.ListShareLinks", func(ctx context.Context, p *client) error {
			_, err := p.links.ListShareLinks(ctx, req(&symbolonv1.ListShareLinksRequest{}))
			return err
		}},
		"RevokeShareLink of an owner's share link": {"symbolon.v1.ShareLinkService.RevokeShareLink", func(ctx context.Context, p *client) error {
			_, err := p.links.RevokeShareLink(ctx, req(&symbolonv1.RevokeShareLinkRequest{Id: revocable.Link.ID[:]}))
			return err
		}},
		"OpenShareLink of an owner's share link with its access secret": {"symbolon.v1.ShareLinkService.OpenShareLink", func(ctx context.Context, p *client) error {
			s := newShareLink(t, 1, "")
			must(owner.links.CreateShareLink(ctx, createReq(s)))
			_, err := p.links.OpenShareLink(ctx, openReq(t, s, ""))
			return err
		}},
	}
}

// TestShareLinkFlow: a share is created, listed, opened by an anonymous recipient who can decrypt it, counted, and
// gone after its last view; wrong access secrets are counted and lock the share (spec/08 §5).
func TestShareLinkFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, anon := e.signUp("alice"), e.anonymous()

	s := newShareLink(t, 2, "pw for the call")
	must(alice.links.CreateShareLink(ctx, createReq(s)))
	_, err := alice.links.CreateShareLink(ctx, createReq(s))
	expect(t, "same id twice", err, connect.CodeAborted)

	_, err = anon.links.OpenShareLink(ctx, openReq(t, s, "wrong pw"))
	expect(t, "wrong password", err, connect.CodePermissionDenied)
	res := must(anon.links.OpenShareLink(ctx, openReq(t, s, "pw for the call")))
	o, err := sharelink.NewOpener(s.Link, "pw for the call")
	if err != nil {
		t.Fatal(err)
	}
	content, meta, err := o.Open(res.Msg.GetMeta(), res.Msg.GetBlob())
	if err != nil || content.Fields[0].Value != "s3cret" || meta.MaxViews != 2 {
		t.Fatalf("recipient: %+v %v", content, err)
	}
	must(anon.links.OpenShareLink(ctx, openReq(t, s, "pw for the call")))
	_, err = anon.links.OpenShareLink(ctx, openReq(t, s, "pw for the call"))
	expect(t, "third view of a two-view share", err, connect.CodeNotFound)

	list := must(alice.links.ListShareLinks(ctx, req(&symbolonv1.ListShareLinksRequest{PageSize: 10})))
	if len(list.Msg.GetLinks()) != 1 || list.Msg.GetHasMore() {
		t.Fatalf("list: %v", list.Msg)
	}
	l := list.Msg.GetLinks()[0]
	if !bytes.Equal(l.GetId(), s.Link.ID[:]) || l.GetState() != symbolonv1.ShareLinkState_SHARE_LINK_STATE_CONSUMED ||
		len(l.GetViewedAt()) != 2 || l.GetFailedAttempts() != 1 || l.GetMaxViews() != 2 {
		t.Fatalf("listed share: %v", l)
	}
	if l.GetExpiresAt().AsTime().Unix() != int64(meta.Expires) {
		t.Fatal("enforced expiry differs from the meta")
	}

	// Revocation by the owner only; bob cannot see or end alice's share.
	r := newShareLink(t, 1, "")
	must(alice.links.CreateShareLink(ctx, createReq(r)))
	bob := e.signUp("bob")
	_, err = bob.links.RevokeShareLink(ctx, req(&symbolonv1.RevokeShareLinkRequest{Id: r.Link.ID[:]}))
	expect(t, "bob revokes", err, connect.CodeNotFound)
	must(alice.links.RevokeShareLink(ctx, req(&symbolonv1.RevokeShareLinkRequest{Id: r.Link.ID[:]})))
	_, err = anon.links.OpenShareLink(ctx, openReq(t, r, ""))
	expect(t, "open a revoked share", err, connect.CodeNotFound)
	if n := len(must(bob.links.ListShareLinks(ctx, req(&symbolonv1.ListShareLinksRequest{}))).Msg.GetLinks()); n != 0 {
		t.Fatalf("bob lists %d shares", n)
	}
	page := must(alice.links.ListShareLinks(ctx, req(&symbolonv1.ListShareLinksRequest{PageSize: 1})))
	if len(page.Msg.GetLinks()) != 1 || !page.Msg.GetHasMore() {
		t.Fatalf("paging: %v", page.Msg)
	}
	rest := must(alice.links.ListShareLinks(ctx, req(&symbolonv1.ListShareLinksRequest{AfterId: page.Msg.GetLinks()[0].GetId()})))
	if len(rest.Msg.GetLinks()) != 1 || rest.Msg.GetHasMore() {
		t.Fatalf("second page: %v", rest.Msg)
	}
}

// TestShareLinkCreateRejectsMeta: the server takes the enforced expiry and view limit from the meta, so a meta that
// does not parse, names another id or expires too late is refused (SL-10).
func TestShareLinkCreateRejectsMeta(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	s := newShareLink(t, 1, "")
	other := newShareLink(t, 1, "")
	now := uint64(time.Now().Unix())
	late, err := cbor.Marshal(sharelink.Meta{V: 1, ID: s.Link.ID[:], Created: now + 3*86400, Expires: now + 32*86400, MaxViews: 1})
	if err != nil {
		t.Fatal(err)
	}
	past, err := cbor.Marshal(sharelink.Meta{V: 1, ID: s.Link.ID[:], Created: now - 7200, Expires: now - 3600, MaxViews: 1})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		meta []byte
		code connect.Code
	}{
		"garbage":           {[]byte{0x01}, connect.CodeInvalidArgument},
		"another id":        {other.Meta, connect.CodeInvalidArgument},
		"beyond 30 days":    {late, connect.CodeInvalidArgument},
		"already expired":   {past, connect.CodeInvalidArgument},
		"unknown key (KDF)": {append(bytes.Clone(s.Meta[:len(s.Meta)-0]), 0x00), connect.CodeInvalidArgument},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := alice.links.CreateShareLink(ctx, req(&symbolonv1.CreateShareLinkRequest{Id: s.Link.ID[:], Meta: tc.meta,
				Blob: s.Blob, Verifier: s.Verifier[:]}))
			expect(t, name, err, tc.code)
		})
	}
}

// TestShareLinkJSONProtocol speaks to OpenShareLink exactly like the recipient page: Connect unary over JSON with
// base64 bytes, no session, no cookies (spec/08 §6 step 3).
func TestShareLinkJSONProtocol(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	s := newShareLink(t, 1, "")
	must(alice.links.CreateShareLink(ctx, createReq(s)))
	body, _ := json.Marshal(map[string]string{"id": base64.StdEncoding.EncodeToString(s.Link.ID[:]),
		"access": base64.StdEncoding.EncodeToString(accessOf(t, s, ""))})
	post := func() (*http.Response, []byte) {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, e.srv.URL+api.OpenShareLinkProcedure, bytes.NewReader(body))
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
		b, _ := io.ReadAll(res.Body)
		return res, b
	}
	res, b := post()
	var got struct{ Meta, Blob string }
	if res.StatusCode != http.StatusOK || json.Unmarshal(b, &got) != nil {
		t.Fatalf("%d %s", res.StatusCode, b)
	}
	meta, _ := base64.StdEncoding.DecodeString(got.Meta)
	blob, _ := base64.StdEncoding.DecodeString(got.Blob)
	if !bytes.Equal(meta, s.Meta) || !bytes.Equal(blob, s.Blob) {
		t.Fatal("JSON response differs from the stored share")
	}
	res, b = post()
	if res.StatusCode != http.StatusNotFound || !strings.Contains(string(b), `"not_found"`) {
		t.Fatalf("second open: %d %s", res.StatusCode, b)
	}
}

// TestShareLinkConfig: without ShareLinks the service is not mounted; ShareOpen limits OpenShareLink only.
func TestShareLinkConfig(t *testing.T) {
	off := newEnvWith(t, func(c *api.Config) { c.ShareLinks = false })
	res, err := http.Post(off.srv.URL+api.OpenShareLinkProcedure, "application/json", strings.NewReader("{}"))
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
	s := newShareLink(t, 5, "")
	must(alice.links.CreateShareLink(ctx, createReq(s)))
	for i := range 2 {
		_, err := anon.links.OpenShareLink(ctx, openReq(t, s, ""))
		expect(t, "open within the burst", err, 0)
		_ = i
	}
	_, err = anon.links.OpenShareLink(ctx, openReq(t, s, ""))
	expect(t, "open beyond the burst", err, connect.CodeResourceExhausted)
	_, err = anon.auth.ResolveAccount(ctx, req(&symbolonv1.ResolveAccountRequest{Handle: "alice"}))
	expect(t, "other public methods are not limited by ShareOpen", err, 0)
}

// TestShareLinkStorageFailures: a broken table fails the request with Internal and returns nothing.
func TestShareLinkStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, anon := e.signUp("alice"), e.anonymous()
	s := newShareLink(t, 5, "")
	must(alice.links.CreateShareLink(ctx, createReq(s)))
	for name, tc := range map[string]struct {
		role string
		do   func() error
	}{
		"open": {"app_owner", func() error { _, err := anon.links.OpenShareLink(ctx, openReq(t, s, "")); return err }},
		"list": {"app_rw", func() error {
			_, err := alice.links.ListShareLinks(ctx, req(&symbolonv1.ListShareLinksRequest{}))
			return err
		}},
		"create": {"app_owner", func() error {
			_, err := alice.links.CreateShareLink(ctx, createReq(newShareLink(t, 1, "")))
			return err
		}},
		"revoke": {"app_owner", func() error {
			_, err := alice.links.RevokeShareLink(ctx, req(&symbolonv1.RevokeShareLinkRequest{Id: s.Link.ID[:]}))
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			restore := e.sabotage("share_links", tc.role)
			err := tc.do()
			restore()
			expect(t, name, err, connect.CodeInternal)
		})
	}
}
