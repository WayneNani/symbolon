package api_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// age moves the registration of an authority into the past.
func (e *env) age(t *testing.T, authority store.ID, by time.Duration) {
	t.Helper()
	if _, err := e.db.Admin.Exec(context.Background(), "update app.authorities set created_at = now() - $2::interval where id = $1",
		authority, by); err != nil {
		t.Fatal(err)
	}
}

// allowedFrom returns the time of the detail DeletionNotYet, or the zero time.
func allowedFrom(t *testing.T, err error) time.Time {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return time.Time{}
	}
	for _, d := range ce.Details() {
		if v, ok := must(d.Value()).(*symbolonv1.DeletionNotYet); ok {
			return v.GetAllowedFrom().AsTime()
		}
	}
	return time.Time{}
}

// TestRule_AD1_AuthorityAge: a session alone does not delete the account. An authority that the session registered
// itself may delete only after 7 days, no recovery or emergency authority ever may, and both rules hold in the
// transaction that deletes, not only when the challenge is issued (spec/05 AD-1, migration 00037).
func TestRule_AD1_AuthorityAge(t *testing.T) {
	const day = 24 * time.Hour
	begin := func(c *client, a store.ID) (*symbolonv1.BeginAccountDeletionResponse, error) {
		res, err := c.privacy.BeginAccountDeletion(context.Background(), req(&symbolonv1.BeginAccountDeletionRequest{AuthorityId: a[:]}))
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}
	remove := func(c *client, b *symbolonv1.BeginAccountDeletionResponse, a store.ID, keys *crypto.AuthorityKeys) error {
		_, err := c.privacy.DeleteAccount(context.Background(), req(c.deletion(b, a, keys, c.handle)))
		return err
	}
	for kind, want := range map[symbolonv1.AuthorityKind]bool{
		symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE:    true,
		symbolonv1.AuthorityKind_AUTHORITY_KIND_PASSKEY:   true,
		symbolonv1.AuthorityKind_AUTHORITY_KIND_RECOVERY:  false,
		symbolonv1.AuthorityKind_AUTHORITY_KIND_EMERGENCY: false,
	} {
		t.Run(kind.String(), func(t *testing.T) {
			e := newEnv(t)
			alice := e.signUp("alice")
			holder := *alice
			holder.keys = nil // only the session: the owner's authority key is not needed below
			holder.connect()
			added, keys := holder.registerAuthority(kind)

			_, err := begin(&holder, added)
			expect(t, "fresh authority", err, connect.CodePermissionDenied)
			from := allowedFrom(t, err)
			if want != !from.IsZero() {
				t.Fatalf("detail DeletionNotYet: %v, want %v (%v)", from, want, err)
			}
			if want && (time.Until(from) < 7*day-time.Minute || time.Until(from) > 7*day+time.Minute) {
				t.Errorf("allowed from %v", from)
			}
			// The challenge of an aged authority does not help one that is too young when the account is deleted.
			e.age(t, added, 7*day+time.Minute)
			b, err := begin(&holder, added)
			if !want {
				expect(t, "aged authority of a kind that never deletes", err, connect.CodePermissionDenied)
				b = alice.beginDeletion(t)
				if _, err := e.db.Admin.Exec(context.Background(), "update app.auth_challenges set authority_id = $1", added); err != nil {
					t.Fatal(err)
				}
				expect(t, "with a challenge", remove(&holder, b, added, keys), connect.CodePermissionDenied)
			} else {
				expect(t, "aged authority", err, 0)
				e.age(t, added, 7*day-time.Minute)
				expect(t, "too young in the deletion", remove(&holder, b, added, keys), connect.CodePermissionDenied)
			}
			if n := e.count("select count(*) from app.accounts where handle = 'alice' and deleted_at is null"); n != 1 {
				t.Fatal("the account is gone")
			}
			if !want {
				return
			}
			e.age(t, added, 7*day+time.Minute)
			b = must(begin(&holder, added))
			must(alice.auth.RevokeAuthority(context.Background(), req(&symbolonv1.RevokeAuthorityRequest{AuthorityId: added[:]})))
			expect(t, "revoked since the challenge", remove(&holder, b, added, keys), connect.CodePermissionDenied)
			other, okeys := holder.registerAuthority(kind)
			e.age(t, other, 7*day+time.Minute)
			expect(t, "after 7 days", remove(&holder, must(begin(&holder, other)), other, okeys), 0)
		})
	}
	t.Run("founding authority", func(t *testing.T) {
		e := newEnv(t)
		alice := e.signUp("alice")
		expect(t, "on the first day", remove(alice, alice.beginDeletion(t), alice.authority, alice.keys), 0)
	})
	t.Run("another account's authority", func(t *testing.T) {
		e := newEnv(t)
		alice, bob := e.signUp("alice"), e.signUp("bob")
		_, err := begin(alice, bob.authority)
		expect(t, "begin", err, connect.CodePermissionDenied)
		_, err = begin(alice, randID())
		expect(t, "unknown authority", err, connect.CodePermissionDenied)
	})
}

// TestListAuthorities (spec/02 LC-2): the listing shows every authority and credential that can sign in, in pages,
// and nothing revoked or of another account.
func TestListAuthorities(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	kinds := map[string]symbolonv1.AuthorityKind{string(alice.authority[:]): symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE}
	for _, k := range []symbolonv1.AuthorityKind{symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE,
		symbolonv1.AuthorityKind_AUTHORITY_KIND_PASSKEY, symbolonv1.AuthorityKind_AUTHORITY_KIND_RECOVERY,
		symbolonv1.AuthorityKind_AUTHORITY_KIND_EMERGENCY} {
		id, _ := alice.registerAuthority(k)
		kinds[string(id[:])] = k
	}
	gone, _ := alice.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE)
	must(alice.auth.RevokeAuthority(ctx, req(&symbolonv1.RevokeAuthorityRequest{AuthorityId: gone[:]})))
	bob.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE)
	bound := randID()
	creds := map[string][]byte{}
	for i := range 3 {
		id, authority := []byte{byte(i + 1)}, []byte(nil)
		if i == 0 {
			authority = bound[:]
		}
		if _, err := e.db.Admin.Exec(ctx, "insert into app.webauthn_credentials (credential_id, account_id, authority_id, credential) values ($1, $2, $3, '{}')",
			id, alice.account, authority); err != nil {
			t.Fatal(err)
		}
		creds[string(id)] = authority
	}
	must(alice.auth.RevokeCredential(ctx, req(&symbolonv1.RevokeCredentialRequest{CredentialId: []byte{3}})))
	delete(creds, "\x03")

	r := &symbolonv1.ListAuthoritiesRequest{PageSize: 2}
	gotA, gotC := map[string]symbolonv1.AuthorityKind{}, map[string][]byte{}
	for page := 1; ; page++ {
		res := must(alice.auth.ListAuthorities(ctx, req(r))).Msg
		if len(res.GetAuthorities()) > 2 || len(res.GetCredentials()) > 2 {
			t.Fatalf("page %d is larger than asked for", page)
		}
		for _, a := range res.GetAuthorities() {
			if len(a.GetKid()) != 32 || time.Since(a.GetRegisteredAt().AsTime()).Abs() > time.Minute {
				t.Errorf("authority %v", a)
			}
			gotA[string(a.GetAuthorityId())] = a.GetKind()
			r.AfterAuthorityId = a.GetAuthorityId()
		}
		for _, c := range res.GetCredentials() {
			if time.Since(c.GetRegisteredAt().AsTime()).Abs() > time.Minute {
				t.Errorf("credential %v", c)
			}
			gotC[string(c.GetCredentialId())] = c.GetAuthorityId()
			r.AfterCredentialId = c.GetCredentialId()
		}
		if !res.GetHasMore() {
			if page != 3 {
				t.Errorf("%d pages, want 3", page)
			}
			break
		}
	}
	if len(gotA) != len(kinds) || len(gotC) != len(creds) {
		t.Fatalf("%d authorities, %d credentials, want %d, %d", len(gotA), len(gotC), len(kinds), len(creds))
	}
	for id, k := range kinds {
		if gotA[id] != k {
			t.Errorf("authority %x: %v, want %v", id, gotA[id], k)
		}
	}
	for id, a := range creds {
		if !bytes.Equal(gotC[id], a) {
			t.Errorf("credential %x of %x, want %x", id, gotC[id], a)
		}
	}
	for name, bad := range map[string]*symbolonv1.ListAuthoritiesRequest{"short id": {AfterAuthorityId: []byte("x")},
		"page size": {PageSize: 257}} {
		_, err := alice.auth.ListAuthorities(ctx, req(bad))
		expect(t, name, err, connect.CodeInvalidArgument)
	}
}
