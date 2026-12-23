package api_test

import (
	"context"
	"encoding/hex"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
)

// disableDuringSignIn lets the next accepted sign-in challenge disable the account: the operator's change lands
// between the server's check of the authority and the creation of the session.
func (e *env) disableDuringSignIn(t *testing.T, c *client) {
	t.Helper()
	// The test database belongs to this test alone; the account id is a hex literal of the test's own.
	stmt := `create function public.disable_now() returns trigger language plpgsql security definer as $f$
	           begin perform app.operator_set_account_disabled('` + hex.EncodeToString(c.account[:]) + `', true); return null; end $f$;
	         create trigger zz_disable after insert on app.used_challenges for each row execute function public.disable_now()`
	if _, err := e.db.Admin.Exec(context.Background(), stmt); err != nil {
		t.Fatal(err)
	}
}

// TestRule_SV5_DisableDuringSignIn: a sign-in in progress while the operator disables the account ends as a failed
// sign-in and leaves no session that the enable would bring to life.
func TestRule_SV5_DisableDuringSignIn(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"authority", "machine"} {
		t.Run(kind, func(t *testing.T) {
			e := newEnv(t)
			alice := e.signUp("alice")
			machine, keys := alice.registerMachine()
			signIn := func() (*client, error) { return alice.signIn(alice.authority, alice.keys) }
			if kind == "machine" {
				signIn = func() (*client, error) { return alice.machineSignIn(machine, keys) }
			}
			must(signIn())
			e.disableDuringSignIn(t, alice)
			_, err := signIn()
			expect(t, "sign-in across the disable", err, connect.CodeUnauthenticated)
			if _, err := e.db.Admin.Exec(ctx, "drop trigger zz_disable on app.used_challenges"); err != nil {
				t.Fatal(err)
			}
			if _, err := e.db.Admin.Exec(ctx, "select app.operator_set_account_disabled($1, false)", alice.account); err != nil {
				t.Fatal(err)
			}
			if n := e.count("select count(*) from app.sessions where revoked_at is null"); n != 0 {
				t.Errorf("%d live sessions after the enable", n)
			}
			_, err = alice.share.ListVaults(ctx, req(&symbolonv1.ListVaultsRequest{}))
			expect(t, "session from before the disable", err, connect.CodeUnauthenticated)
			must(signIn())
		})
	}
}
