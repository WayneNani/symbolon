package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/idpflow/idptest"
)

// withIdP starts a fake IdP for the world: the memserver accepts its key set (IP-13), every cli logs in through it
// on the world's clock.
func (w *world) withIdP(t *testing.T) *idptest.Provider {
	t.Helper()
	p := idptest.New()
	t.Cleanup(p.Close)
	p.Now = func() time.Time { return time.Unix(w.clock, 0) }
	p.Groups = []string{"team"}
	keys, err := oidc.ParseKeySet(p.JWKS())
	if err != nil {
		t.Fatal(err)
	}
	w.srv.SetIdPIssuers(map[string]*oidc.KeySet{p.Issuer(): keys})
	w.oidc = &idpflow.Config{HTTP: p.Client(), Open: p.Browser, Timeout: 5 * time.Second,
		Now: func() time.Time { return time.Unix(w.clock, 0) }}
	return p
}

// TestIdPCommands (spec/24): the policy key on the command line, the server mirror set by the appending owner, the
// login with the server's acceptance, the honest-client check on the org's vaults, status with the offboarding
// hint, the subject binding and its reset, the removal of the policy.
func TestIdPCommands(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	w, a, b, d := tm.w, tm.a, tm.b, tm.d
	p := w.withIdP(t)
	a.must("", "vault", "create", "--org", "team", "ops")
	a.must("s3cret\n", "item", "add", "--vault", "ops", "--type", "login", "--title", "db", "--password")
	ops := a.vaultID("ops")
	if _, ok := w.srv.IdPVaultOrg(ops); ok {
		t.Fatal("an org vault is linked for the IdP gate before the org has an IdP policy")
	}

	// Usage and values: each subcommand takes exactly its arguments.
	a.fail("invalid usage", "", "org", "idp")
	a.fail("invalid usage", "", "org", "idp", "frob", "team")
	for _, args := range [][]string{{"login", "team", "x"}, {"status", "team", "x"}, {"reset", "team"},
		{"reset", "team", "alice", "x"}} {
		a.fail("invalid usage", "", append([]string{"org", "idp"}, args...)...)
	}
	a.fail("does not require an IdP login", "", "org", "idp", "status", "team")
	for _, tc := range [][]string{
		{"invalid policy value", "idp=http://idp.example.org,symbolon"},
		{"idp takes none or", "idp=" + p.Issuer()},
		{"max_age is a number", "idp=" + p.Issuer() + ",symbolon,soon"},
		{"max_age is a number", "idp=" + p.Issuer() + ",symbolon,-1h"},
		{"invalid policy value", "idp=" + p.Issuer() + ",symbolon,30m"},
	} {
		a.fail(tc[0], "y\n", "org", "propose", "team", "policy", tc[1])
	}

	// The owner sets the policy; its client links the org vault and sets the server's mirror (IP-15).
	out := a.must("y\n", "org", "propose", "team", "policy", "idp="+p.Issuer()+",symbolon,12h,team")
	hasAll(t, "policy", out, "idp.issuer = "+p.Issuer()+"  (was none)",
		"idp.client_id = symbolon", "idp.max_age = 43200", "idp.group = team", "mirror of the IdP policy is set")
	if v, ok := w.srv.IdPMirror(a.orgID("team")); !ok || v.MaxAge != 43200 {
		t.Fatalf("mirror %+v %v", v, ok)
	}
	if org, ok := w.srv.IdPVaultOrg(ops); !ok || org != a.orgID("team") {
		t.Fatalf("org vault not linked after the policy: %x %v", org, ok)
	}
	hasAll(t, "policy view", a.must("", "org", "policy", "team"), "idp.issuer = "+p.Issuer())

	// Without a login the org vault is refused (client and server); the personal vault is not affected.
	r := a.run("", "item", "list", "--vault", "ops")
	if r.code == 0 || !strings.Contains(r.err, "recent login at its IdP") {
		t.Fatalf("org vault without login: %+v", r)
	}
	a.must("", "item", "list")

	// Login: the server accepts it, the vault opens.
	out = a.must("", "org", "idp", "login", "team")
	hasAll(t, "login", out, "IdP login for team as user-1", "The server accepts this device's sessions")
	hasAll(t, "vault after login", a.must("", "item", "list", "--vault", "ops"), "db")
	// An org vault created under the policy is linked at once (IP-15): the server gates it from its first entry.
	a.must("", "vault", "create", "--org", "team", "ops2")
	if org, ok := w.srv.IdPVaultOrg(a.vaultID("ops2")); !ok || org != a.orgID("team") {
		t.Fatalf("org vault created under the policy not linked: %x %v", org, ok)
	}

	// Status: the owner sees the members without a login and the offboarding hint.
	out = a.must("", "org", "idp", "status", "team")
	hasAll(t, "status", out, "This device: logged in", "Server: enforces the policy.", "No valid IdP login: bob",
		"symbolon org offboard team dave")

	// A member logs in with its own IdP account; its status has no member list.
	p.Subject = "dave"
	hasAll(t, "dave login", d.must("", "org", "idp", "login", "team"), "as dave")
	if out := d.must("", "org", "idp", "status", "team"); strings.Contains(out, "No valid IdP login") {
		t.Fatalf("member sees the member list: %q", out)
	}

	// The wrong group: the client's own check refuses the token.
	p.Groups = []string{"staff"}
	b.fail("group", "", "org", "idp", "login", "team")
	p.Groups = []string{"team"}

	// Another IdP account for alice: the server refuses (subject binding, IP-12); an admin resets it.
	p.Subject = "mallory"
	a.fail("the server refused the IdP login", "", "org", "idp", "login", "team")
	p.Subject = "bob"
	b.must("", "org", "idp", "login", "team")
	b.must("", "contact", "add", "alice")
	hasAll(t, "reset", b.must("", "org", "idp", "reset", "team", "alice"), "binding of alice in team is reset")
	p.Subject = "mallory"
	r = a.run("", "org", "idp", "login", "team")
	if r.code != 0 || !strings.Contains(r.err, "IdP account differs") {
		t.Fatalf("login with another subject after the reset: %+v", r)
	}

	// The login runs out after max_age (client check).
	w.clock += 12*3600 + 10
	r = a.run("", "item", "list", "--vault", "ops")
	if r.code == 0 || !strings.Contains(r.err, "recent login at its IdP") {
		t.Fatalf("org vault after max_age: %+v", r)
	}
	hasAll(t, "stale status", a.must("", "org", "idp", "status", "team"), "no valid login")

	// The quorum drops the policy; the owner (logged in) clears the mirror; the vault opens without a login.
	p.Subject = "mallory"
	a.must("", "org", "idp", "login", "team")
	out = a.must("y\n", "org", "propose", "team", "policy", "idp=none")
	hasAll(t, "policy without idp", out, "idp.issuer = none  (was "+p.Issuer()+")", "idp.group = none  (was team)")
	if _, ok := w.srv.IdPMirror(a.orgID("team")); ok {
		t.Fatal("mirror kept after the policy dropped idp")
	}
	w.clock += 13 * 3600
	hasAll(t, "vault without policy", a.must("", "item", "list", "--vault", "ops"), "db")
	a.fail("does not require an IdP login", "", "org", "idp", "login", "team")
}

// TestIdPMirrorByAnotherAdmin: when the appending admin could not set the mirror, the next owner or admin that
// logs in sets it (self-healing, IP-15); a member's login before that is recorded on the device only.
func TestIdPMirrorByAnotherAdmin(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	w, a, b, d := tm.w, tm.a, tm.b, tm.d
	p := w.withIdP(t)
	a.must("y\n", "org", "propose", "team", "policy", "idp="+p.Issuer()+",symbolon,3600")
	w.srv.ClearIdPMirror(a.orgID("team")) // the mirror is lost (or the server never set it)
	p.Subject = "dave"
	out := d.must("", "org", "idp", "login", "team")
	hasAll(t, "member login without mirror", out, "does not enforce the org's IdP policy yet")
	hasAll(t, "status without mirror", d.must("", "org", "idp", "status", "team"), "does not enforce the policy")
	p.Subject = "bob"
	hasAll(t, "admin heals", b.must("", "org", "idp", "login", "team"), "mirror of the IdP policy is set")
	hasAll(t, "status", b.must("", "org", "idp", "status", "team"), "Server: enforces the policy.")
}

// TestOrgDirectory (spec/24 §6): a list of user names becomes suggestions; nothing changes.
func TestOrgDirectory(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	a := tm.a
	file := filepath.Join(t.TempDir(), "team.txt")
	if err := os.WriteFile(file, []byte("# export\nAlice\nbob\nzed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := a.must("", "org", "directory", "team", "--file", file)
	hasAll(t, "suggestions", out, "zed: no Symbolon account", "carol: member of team but not in the directory",
		"symbolon org offboard team dave", "Suggestions only: nothing was changed")
	if strings.Contains(out, "bob:") {
		t.Fatalf("a listed member is suggested: %q", out)
	}
	for _, tc := range [][]string{
		{"invalid usage", "org", "directory", "team"},
		{"invalid usage", "org", "directory", "team", "--scim", "https://scim.example.org"},
		{"invalid usage", "org", "directory", "team", "--file", file, "--scim", "https://scim.example.org"},
		{"invalid usage", "org", "directory", "--file", file},
		{"no such file", "org", "directory", "team", "--file", file + ".missing"},
		{"invalid configuration", "org", "directory", "team", "--scim", "http://scim.example.org", "--group", "team"},
	} {
		a.fail(tc[0], "", tc[1:]...)
	}
}

// vaultID returns the id of a vault by its local name on this installation.
func (c *cli) vaultID(name string) logs.ID {
	c.w.t.Helper()
	id, err := openDeviceForTest(c.w.t, c).resolveVault(name)
	if err != nil {
		c.w.t.Fatal(err)
	}
	return id
}

// orgID returns the id of an org by its local name on this installation.
func (c *cli) orgID(name string) [16]byte {
	c.w.t.Helper()
	id, err := openDeviceForTest(c.w.t, c).resolveOrg(name)
	if err != nil {
		c.w.t.Fatal(err)
	}
	return id
}

// TestIdPPairing (07 HO-1, 24 IP-17, IP-18): pairing a device into an account whose org requires an IdP login
// succeeds although the new device holds no login yet; it reads the org vault only after its own login.
func TestIdPPairing(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	w, a := tm.w, tm.a
	p := w.withIdP(t)
	a.must("", "vault", "create", "--org", "team", "ops")
	a.must("s3cret\n", "item", "add", "--vault", "ops", "--type", "login", "--title", "db", "--password")
	a.must("y\n", "org", "propose", "team", "policy", "idp="+p.Issuer()+",symbolon,12h,team")
	a.must("", "org", "idp", "login", "team")
	phone := pairWith(w, a, "alice")
	r := phone.run("", "item", "list", "--vault", "ops")
	if r.code == 0 || !strings.Contains(r.err, "recent login at its IdP") {
		t.Fatalf("org vault on the new device without a login: %+v", r)
	}
	phone.must("", "item", "list")
	phone.must("", "org", "idp", "login", "team")
	hasAll(t, "after the login", phone.must("", "item", "list", "--vault", "ops"), "db")
}
