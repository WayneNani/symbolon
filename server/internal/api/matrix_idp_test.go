package api_test

import (
	"context"
	"testing"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// idpCalls returns the matrix rows of IdPService (spec/24). The org that LinkVaultOrg uses never gets a mirror, so
// vault V stays ungated for the other rows; the other rows work on fresh orgs of the owner with reader and writer
// as members.
func idpCalls(t *testing.T, e *env, owner, reader, writer *client, vault store.ID) map[string]call {
	t.Helper()
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		if _, err := e.db.Admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	fresh := func() store.ID {
		org := randID()
		exec("insert into app.orgs (id, owner_account) values ($1, $2)", org, owner.account)
		for _, c := range []*client{reader, writer} {
			exec("insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')", org, c.account)
		}
		return org
	}
	mirrored := func() store.ID {
		org := fresh()
		exec("insert into app.org_idp (org_id, issuer, client_id, max_age, grp, policy_seq) values ($1, $2, $3, 3600, 'team', 1)",
			org, testIssuer, testClient)
		return org
	}
	plain := fresh()
	return map[string]call{
		"GetOrgIdP of an org of the owner": {"symbolon.v1.IdPService.GetOrgIdP", func(ctx context.Context, p *client) error {
			_, err := p.idp.GetOrgIdP(ctx, req(&symbolonv1.GetOrgIdPRequest{OrgId: plain[:]}))
			return err
		}},
		"SetOrgIdP of a fresh org of the owner": {"symbolon.v1.IdPService.SetOrgIdP", func(ctx context.Context, p *client) error {
			org := fresh()
			_, err := p.idp.SetOrgIdP(ctx, req(&symbolonv1.SetOrgIdPRequest{OrgId: org[:], Idp: testOrgIdP, PolicySeq: 1}))
			return err
		}},
		"ClearOrgIdP of a fresh mirrored org with the owner's login": {"symbolon.v1.IdPService.ClearOrgIdP", func(ctx context.Context, p *client) error {
			org := mirrored()
			exec("insert into app.idp_logins (account_id, authority_id, org_id, valid_until) values ($1, $2, $3, now() + interval '1 hour')",
				owner.account, owner.authority, org)
			_, err := p.idp.ClearOrgIdP(ctx, req(&symbolonv1.ClearOrgIdPRequest{OrgId: org[:]}))
			return err
		}},
		"ResetIdPSubject of the reader in a fresh org of the owner": {"symbolon.v1.IdPService.ResetIdPSubject", func(ctx context.Context, p *client) error {
			org := fresh()
			exec("insert into app.idp_subjects (account_id, org_id, subject) values ($1, $2, $3)", reader.account, org, randBytes(32))
			_, err := p.idp.ResetIdPSubject(ctx, req(&symbolonv1.ResetIdPSubjectRequest{OrgId: org[:], AccountId: reader.account[:]}))
			return err
		}},
		"LinkVaultOrg of the owner's vault to an org of the owner": {"symbolon.v1.IdPService.LinkVaultOrg", func(ctx context.Context, p *client) error {
			_, err := p.idp.LinkVaultOrg(ctx, req(&symbolonv1.LinkVaultOrgRequest{VaultId: vault[:], OrgId: plain[:]}))
			return err
		}},
		"PresentIdPAssertion for a fresh mirrored org": {"symbolon.v1.IdPService.PresentIdPAssertion", func(ctx context.Context, p *client) error {
			org := mirrored()
			token := "a.b.c"
			if p.session != nil {
				token = p.tokenFor("user", nil)
			}
			_, err := p.present(org, token)
			return err
		}},
	}
}
