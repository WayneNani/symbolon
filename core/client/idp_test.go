package client_test

import (
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/core/sync"
)

const idpJWKS = `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1",` +
	`"x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`

// TestIdPTransport: the IdPService calls of the transport against the honest fake (spec/24 IP-9…IP-15) and
// malformed answers.
func TestIdPTransport(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	if c.Anonymous().SessionPublicKey() != nil || len(a.s.SessionPublicKey()) != 32 {
		t.Fatal("session key")
	}
	keys, err := oidc.ParseKeySet([]byte(idpJWKS))
	ok(t, err)
	v := logs.IdPPolicy{Issuer: "https://idp.example.org", ClientID: "symbolon", MaxAge: 3600, Group: "team"}
	f.mem.SetIdPIssuers(map[string]*oidc.KeySet{v.Issuer: keys})
	org, vault := logs.NewID(), logs.NewID()
	ok(t, a.s.CreateOrg(ctx, org))
	ok(t, a.s.CreateVault(ctx, vault))
	view, err := a.s.GetOrgIdP(ctx, org)
	ok(t, err)
	if view.Policy != nil {
		t.Fatal("mirror before set")
	}
	ok(t, a.s.LinkVaultOrg(ctx, vault, org))
	ok(t, a.s.SetOrgIdP(ctx, org, v, 3))
	view, err = a.s.GetOrgIdP(ctx, org)
	ok(t, err)
	if view.Policy == nil || *view.Policy != v || view.PolicySeq != 3 || len(view.Vaults) != 1 || view.ValidUntil != 0 {
		t.Fatalf("view %+v", view)
	}
	other := v
	other.Issuer = "https://other.example.org"
	is(t, "unconfigured issuer", a.s.SetOrgIdP(ctx, org, other, 3), sync.ErrSequence)
	_, err = a.s.PresentIdPAssertion(ctx, org, "a.b.c")
	is(t, "forged token", err, sync.ErrForbidden)
	is(t, "reset without binding", a.s.ResetIdPSubject(ctx, org, a.id), sync.ErrIdPLogin) // gated: no login
	is(t, "gated link", a.s.LinkVaultOrg(ctx, vault, org), sync.ErrIdPLogin)
	f.hook("/symbolon.v1.IdPService/PresentIdPAssertion", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.PresentIdPAssertionResponse{ValidUntil: timestamppb.New(timestamppb.Now().AsTime())}), nil
	})
	until, err := a.s.PresentIdPAssertion(ctx, org, "a.b.c")
	ok(t, err)
	if until == 0 {
		t.Fatal("valid_until")
	}
	f.hook("/symbolon.v1.IdPService/PresentIdPAssertion", nil)
	is(t, "gated clear", a.s.ClearOrgIdP(ctx, org), sync.ErrIdPLogin)
	f.mem.ClearIdPMirror(org)
	is(t, "clear without mirror", a.s.ClearOrgIdP(ctx, org), sync.ErrNotFound)

	many := make([][]byte, 4097)
	members := make([]*symbolonv1.IdPMemberLogin, 4097)
	for i := range many {
		many[i] = make([]byte, 16)
		members[i] = &symbolonv1.IdPMemberLogin{AccountId: make([]byte, 16)}
	}
	for _, tc := range []struct {
		name string
		res  *symbolonv1.GetOrgIdPResponse
		err  error
	}{
		{"members", &symbolonv1.GetOrgIdPResponse{Members: []*symbolonv1.IdPMemberLogin{{AccountId: make([]byte, 16),
			ValidUntil: timestamppb.New(timestamppb.Now().AsTime())}}}, nil},
		{"too many vaults", &symbolonv1.GetOrgIdPResponse{LinkedVaultIds: many}, client.ErrProtocol},
		{"too many members", &symbolonv1.GetOrgIdPResponse{Members: members}, client.ErrProtocol},
		{"vault id short", &symbolonv1.GetOrgIdPResponse{LinkedVaultIds: [][]byte{{1}}}, client.ErrProtocol},
		{"account id short", &symbolonv1.GetOrgIdPResponse{Members: []*symbolonv1.IdPMemberLogin{{AccountId: []byte{1}}}},
			client.ErrProtocol},
	} {
		f.hook("/symbolon.v1.IdPService/GetOrgIdP", func(connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(tc.res), nil
		})
		v, err := a.s.GetOrgIdP(ctx, org)
		if tc.err == nil {
			ok(t, err)
			if len(v.Members) != 1 || v.Members[0].ValidUntil == 0 {
				t.Fatalf("%s: %+v", tc.name, v)
			}
			continue
		}
		is(t, tc.name, err, tc.err)
	}
	f.hook("/symbolon.v1.IdPService/GetOrgIdP", nil)
	_, err = a.s.GetOrgIdP(ctx, logs.NewID())
	is(t, "unknown org", err, sync.ErrForbidden)
}
