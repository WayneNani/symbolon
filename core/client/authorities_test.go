package client_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

const listAuthorities = "/symbolon.v1.AuthService/ListAuthorities"

var _ sync.RegistrationTransport = (*client.Session)(nil)

func regAuthority(n byte) *symbolonv1.RegisteredAuthority {
	return &symbolonv1.RegisteredAuthority{AuthorityId: bytes.Repeat([]byte{n}, 16),
		Kind: symbolonv1.AuthorityKind_AUTHORITY_KIND_PASSKEY, Kid: bytes.Repeat([]byte{n}, 32),
		RegisteredAt: timestamppb.New(time.Unix(int64(n), 0))}
}

func regCredential(id string, authority ...byte) *symbolonv1.RegisteredCredential {
	return &symbolonv1.RegisteredCredential{CredentialId: []byte(id), AuthorityId: authority,
		RegisteredAt: timestamppb.New(time.Unix(7, 0))}
}

// TestListAuthorities (02 LC-2): both lists over several pages, each with its own cursor; a list that never ends is
// cut and marked; malformed pages are refused; a server without the call is ErrUnimplemented.
func TestListAuthorities(t *testing.T) {
	f := newFake(t)
	a := create(t, f, f.client(), "alice")
	_, err := a.s.ListAuthorities(ctx)
	is(t, "server without the call", err, client.ErrUnimplemented)

	bound := bytes.Repeat([]byte{2}, 16)
	pages := []*symbolonv1.ListAuthoritiesResponse{
		{Authorities: []*symbolonv1.RegisteredAuthority{regAuthority(1), regAuthority(2)},
			Credentials: []*symbolonv1.RegisteredCredential{regCredential("a", bound...)}, HasMore: true},
		{Credentials: []*symbolonv1.RegisteredCredential{regCredential("b")}, HasMore: true},
		{Authorities: []*symbolonv1.RegisteredAuthority{{AuthorityId: bytes.Repeat([]byte{3}, 16), Kid: make([]byte, 32), Kind: 99}}},
	}
	var asked []*symbolonv1.ListAuthoritiesRequest
	f.hook(listAuthorities, func(r connect.AnyRequest) (connect.AnyResponse, error) {
		asked = append(asked, r.Any().(*symbolonv1.ListAuthoritiesRequest))
		return connect.NewResponse(pages[len(asked)-1]), nil
	})
	got, err := a.s.ListAuthorities(ctx)
	ok(t, err)
	if len(got.Authorities) != 3 || len(got.Credentials) != 2 || got.Truncated {
		t.Fatalf("listed %+v", got)
	}
	x := got.Authorities[1]
	if x.ID != logs.ID(bound) || x.Kind != logs.AuthorityPasskey || x.Kid[0] != 2 || x.Registered.Unix() != 2 || got.Authorities[2].Kind != "" {
		t.Errorf("authorities %+v", got.Authorities)
	}
	if c := got.Credentials; string(c[0].ID) != "a" || c[0].Authority != logs.ID(bound) || c[0].Registered.Unix() != 7 || c[1].Authority != (logs.ID{}) {
		t.Errorf("credentials %+v", c)
	}
	if last := asked[2]; !bytes.Equal(last.GetAfterAuthorityId(), bound) || string(last.GetAfterCredentialId()) != "b" {
		t.Errorf("cursors of the last page %v", last)
	}

	n := 0
	f.hook(listAuthorities, func(connect.AnyRequest) (connect.AnyResponse, error) {
		n++
		return connect.NewResponse(&symbolonv1.ListAuthoritiesResponse{
			Authorities: []*symbolonv1.RegisteredAuthority{regAuthority(byte(n))}, HasMore: true}), nil
	})
	got, err = a.s.ListAuthorities(ctx)
	ok(t, err)
	if !got.Truncated || n != 16 || len(got.Authorities) != 16 {
		t.Errorf("endless listing: %d pages, %d authorities, truncated %v", n, len(got.Authorities), got.Truncated)
	}

	short, kid := regAuthority(1), regAuthority(1)
	short.AuthorityId, kid.Kid = []byte{1}, []byte{1}
	for name, res := range map[string]*symbolonv1.ListAuthoritiesResponse{
		"empty page with more": {HasMore: true},
		"short id":             {Authorities: []*symbolonv1.RegisteredAuthority{short}},
		"short kid":            {Authorities: []*symbolonv1.RegisteredAuthority{kid}},
		"repeated authority":   {Authorities: []*symbolonv1.RegisteredAuthority{regAuthority(1), regAuthority(1)}},
		"empty credential id":  {Credentials: []*symbolonv1.RegisteredCredential{regCredential("")}},
		"repeated credential":  {Credentials: []*symbolonv1.RegisteredCredential{regCredential("a"), regCredential("a")}},
		"long credential id":   {Credentials: []*symbolonv1.RegisteredCredential{regCredential(string(make([]byte, 1024)))}},
		"short authority":      {Credentials: []*symbolonv1.RegisteredCredential{regCredential("a", 1)}},
	} {
		f.hook(listAuthorities, func(connect.AnyRequest) (connect.AnyResponse, error) { return connect.NewResponse(res), nil })
		_, err := a.s.ListAuthorities(ctx)
		is(t, name, err, client.ErrProtocol)
	}
}

// TestDeletionWait (05 AD-1): the refusal of a device registered less than 7 days ago has an error of its own with the
// server's time; it stays a refusal, and other refusals stay what they are.
func TestDeletionWait(t *testing.T) {
	f := newFake(t)
	a := create(t, f, f.client(), "alice")
	from := time.Date(2030, 1, 2, 3, 4, 0, 0, time.UTC)
	refuse := func(details ...*connect.ErrorDetail) {
		f.hook(beginDeletion, func(connect.AnyRequest) (connect.AnyResponse, error) {
			ce := connect.NewError(connect.CodePermissionDenied, errors.New("too young"))
			for _, d := range details {
				ce.AddDetail(d)
			}
			return nil, ce
		})
	}
	other, err := connect.NewErrorDetail(&symbolonv1.ProofTimeRejected{})
	ok(t, err)
	wait, err := connect.NewErrorDetail(&symbolonv1.DeletionNotYet{AllowedFrom: timestamppb.New(from)})
	ok(t, err)
	refuse(other, wait)
	_, err = a.s.DeleteAccount(ctx, "alice")
	is(t, "too young", err, client.ErrDeletionWait)
	is(t, "still a refusal", err, sync.ErrForbidden)
	var w *client.DeletionWaitError
	if !errors.As(err, &w) || !w.From.Equal(from) || !bytes.Contains([]byte(err.Error()), []byte("2030-01-02")) {
		t.Errorf("error %v", err)
	}
	refuse(other)
	_, err = a.s.DeleteAccount(ctx, "alice")
	is(t, "another refusal", err, sync.ErrForbidden)
	if errors.Is(err, client.ErrDeletionWait) {
		t.Error("another refusal reads as the waiting time")
	}
}
