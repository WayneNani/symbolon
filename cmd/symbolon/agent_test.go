package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

var requestLine = regexp.MustCompile(`(?m)^Request ([0-9a-f]{8}) `)

// agentSetup: alice with a secret item and a machine that waits in 'machine init' while alice registers it as an
// agent with the given --secret values (spec/23 AG-1).
func agentSetup(t *testing.T, secrets ...string) (*world, *cli, *cli) {
	t.Helper()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("tok-123-not-a-secret\n", "item", "add", "--type", "api-key", "--title", "forgejo token", "--key")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	m := w.cli()
	w.onSleep = func() bool {
		args := []string{"agent", "register", "--name", "claude-ci"}
		for _, s := range secrets {
			args = append(args, "--secret", s)
		}
		a.must(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", args...)
		return false
	}
	m.must("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp, "--name", "ci-runner")
	return w, a, m
}

// TestAgentFlow: register, ask in plain mode, list, approve, deny, revoke (spec/23 §5).
func TestAgentFlow(t *testing.T) {
	t.Parallel()
	w, a, m := agentSetup(t, "forgejo=forgejo token@api.example.org,git.example.org+plain/2m")
	a.must("", "vault", "create", "prod") // the secrets vaults of the directory are searched for records too
	if out := a.must("", "agent", "list"); !strings.Contains(out, "No open agent requests.") {
		t.Fatalf("list before: %q", out)
	}
	var listed string
	w.onSleep = func() bool {
		listed = a.must("", "agent", "list")
		id := requestLine.FindStringSubmatch(listed)[1]
		a.must("yes\n", "agent", "approve", id)
		return false
	}
	out := m.must("", "agent", "request", "--host", "API.example.org", "--purpose", "push the tag", "forgejo")
	if out != "tok-123-not-a-secret\n" {
		t.Fatalf("value: %q", out)
	}
	for _, want := range []string{"agent:       claude-ci", "secret:      forgejo token (value, handle forgejo)",
		"destination: api.example.org", "plaintext to the agent process", "window:      2m0s",
		`purpose:     "push the tag" (stated by the agent, unverified)`} {
		if !strings.Contains(listed, want) {
			t.Errorf("list lacks %q:\n%s", want, listed)
		}
	}

	// Denied.
	w.onSleep = func() bool {
		id := requestLine.FindStringSubmatch(a.must("", "agent", "list"))[1]
		a.must("", "agent", "deny", id)
		return false
	}
	m.fail("denied", "", "agent", "request", "--host", "api.example.org", "forgejo")

	// Approval needs a typed yes.
	w.onSleep = func() bool {
		id := requestLine.FindStringSubmatch(a.must("", "agent", "list"))[1]
		a.fail("not approved", "no\n", "agent", "approve", id)
		a.fail("input", "", "agent", "approve", id)
		a.must("", "agent", "approve", "--yes", id)
		return false
	}
	m.must("", "agent", "request", "--host", "git.example.org", "forgejo")

	// A host the record does not allow is refused on the device and never decided; the agent times out.
	w.onSleep = func() bool {
		out := a.must("", "agent", "list")
		if !strings.Contains(out, "refused: ") {
			t.Errorf("not refused: %q", out)
		}
		id := requestLine.FindStringSubmatch(out)[1]
		a.fail("does not allow", "", "agent", "approve", "--yes", id)
		return true
	}
	m.fail("no decision", "", "agent", "request", "--host", "evil.example.org", "--timeout", "4s", "forgejo")

	// Revocation: the record goes to the trash, the machine cannot ask any more.
	w.onSleep = nil
	a.must("", "agent", "revoke", "claude-ci")
	m.fail("", "", "agent", "request", "--host", "api.example.org", "forgejo")
	a.fail("0 agents match", "", "agent", "revoke", "claude-ci")
}

// TestAgentRegisterAgain: a second registration of the same machine replaces its record; a pinned machine needs no
// typed fingerprint.
func TestAgentRegisterAgain(t *testing.T) {
	t.Parallel()
	w, a, m := agentSetup(t, "forgejo=forgejo token@api.example.org")
	var machine logs.ID
	for id := range w.mbundles {
		machine = id
	}
	a.must("", "agent", "register", "--name", "claude-ci", "--expires", "30d", "--secret",
		"forgejo=forgejo token#api-key@api.example.org/10m", shortID(machine))
	w.onSleep = func() bool {
		out := a.must("", "agent", "list")
		if !strings.Contains(out, "refused: agent: the agent record does not allow this request") {
			t.Errorf("list: %q", out)
		}
		return true
	}
	// Plain mode is not allowed for this secret any more: refused on the device.
	m.fail("no decision", "", "agent", "request", "--host", "api.example.org", "--timeout", "2s", "forgejo")
	if n := strings.Count(a.must("", "item", "list"), "claude-ci"); n != 1 {
		t.Fatalf("%d agent records", n)
	}
}

func TestAgentUsage(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("tok-000-not-a-secret\n", "item", "add", "--type", "api-key", "--title", "tok", "--key")
	a.must("123456789012345\n", "item", "add", "--type", "api-key", "--title", "pin", "--key")
	a.must("", "item", "add", "--type", "note", "--title", "empty")
	for _, tc := range []struct {
		want string
		args []string
	}{
		{"agent register", []string{"agent"}},
		{"agent register", []string{"agent", "nope"}},
		{"at least one --secret", []string{"agent", "register"}},
		{"agent register --secret", []string{"agent", "register", "--secret", "a=tok@a.org", "m1", "m2"}},
		{"invalid --secret", []string{"agent", "register", "--secret", "A=tok@a.org"}},
		{"invalid --secret", []string{"agent", "register", "--secret", "a"}},
		{"names no item", []string{"agent", "register", "--secret", "a=@a.org"}},
		{"invalid --broker", []string{"agent", "register", "--secret", "a=@a.org", "--broker", "a"}},
		{"invalid --broker", []string{"agent", "register", "--secret", "a=@a.org", "--broker", "A=abcd:r"}},
		{"invalid --broker", []string{"agent", "register", "--secret", "a=@a.org", "--broker", "a=:r"}},
		{"invalid --broker", []string{"agent", "register", "--secret", "a=@a.org", "--broker", "a=abcd:Bad"}},
		{"which no --secret has", []string{"agent", "register", "--secret", "a=@a.org", "--broker", "b=abcd:r"}},
		{"names handle a twice", []string{"agent", "register", "--secret", "a=@a.org", "--broker", "a=abcd:r",
			"--broker", "a=abcd:s"}},
		{"names an item", []string{"agent", "register", "--secret", "a=tok@a.org", "--broker", "a=abcd:r"}},
		{"names a field", []string{"agent", "register", "--secret", "a=#otp@a.org", "--broker", "a=abcd:r"}},
		{"0 machines compared", []string{"agent", "register", "--secret", "a=@a.org", "--broker", "a=abcd:r"}},
		{"invalid --secret", []string{"agent", "register", "--secret", "a=tok@a.org/x"}},
		{"invalid --secret", []string{"agent", "register", "--secret", "a=tok@a.org/0s"}},
		{"invalid --secret", []string{"agent", "register", "--secret", "a=tok@a.org/2h"}},
		{"invalid host", []string{"agent", "register", "--secret", "a=tok@localhost"}},
		{"invalid --ttl", []string{"agent", "register", "--secret", "a=tok@a.org", "--expires", "x"}},
		{"no item nope", []string{"agent", "register", "--secret", "a=nope@a.org"}},
		{"has no value", []string{"agent", "register", "--secret", "a=empty@a.org"}},
		{"shorter than 16 bytes", []string{"agent", "register", "--secret", "a=pin@a.org"}},
		{"given twice", []string{"agent", "register", "--secret", "a=tok@a.org", "--secret", "a=tok@b.org"}},
		{"no machine waits", []string{"agent", "register", "--secret", "a=tok@a.org"}},
		{"agent approve", []string{"agent", "approve"}},
		{"0 open requests", []string{"agent", "deny", "abcd"}},
		{"agent revoke", []string{"agent", "revoke"}},
		{"0 agents match", []string{"agent", "revoke", "x"}},
		{"agent request", []string{"agent", "request", "--host", "a.org"}},
		{"flag provided but not defined", []string{"agent", "list", "--x"}},
		{"flag provided but not defined", []string{"agent", "approve", "--x"}},
		{"flag provided but not defined", []string{"agent", "revoke", "--x"}},
		{"flag provided but not defined", []string{"agent", "register", "--x"}},
		{`no vault named "nope"`, []string{"agent", "register", "--vault", "nope", "--secret", "a=tok@a.org"}},
		{"invalid --allow", []string{"agent", "register", "--secret", "a=tok@a.org", "--allow", "A=GET:/x"}},
		{"invalid --allow", []string{"agent", "register", "--secret", "a=tok@a.org", "--allow", "a=GET/x"}},
		{"invalid --allow", []string{"agent", "register", "--secret", "a=tok@a.org", "--allow", "a=TRACE:/x"}},
		{"invalid --allow", []string{"agent", "register", "--secret", "a=tok@a.org", "--allow", "a=GET:x"}},
		{"invalid --allow", []string{"agent", "register", "--secret", "a=tok@a.org", "--allow", "a=:/x"}},
		{"which no --secret has", []string{"agent", "register", "--secret", "a=tok@a.org", "--allow", "b=GET:/x"}},
		{"name a path twice", []string{"agent", "register", "--secret", "a=tok@a.org", "--allow", "a=GET:/x",
			"--allow", "a=POST:/x"}},
	} {
		a.fail(tc.want, "", tc.args...)
	}
	// A short value with +plain is accepted with a note (PX-12); here the registration stops later.
	if r := a.fail("no machine waits", "", "agent", "register", "--secret", "a=pin@a.org+plain"); !strings.Contains(r.err,
		"requests through symbolon-proxy will be refused") {
		t.Fatalf("no note: %q", r.err)
	}
	if r := a.fail("no machine waits", "", "agent", "register", "--secret", "a=tok@a.org"); strings.Contains(r.err,
		"Note:") {
		t.Fatalf("note for a long value: %q", r.err)
	}
	// A wrong fingerprint stops the registration.
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	m0 := w.cli()
	w.onSleep = func() bool {
		a.fail("fingerprint", "AAAA\n", "agent", "register", "--secret", "a=tok@a.org")
		return false
	}
	m0.fail("timed out", "", "machine", "init", "--server", origin, "--account", acct, "--trust",
		statusField(st, "Account fingerprint"))
	w.onSleep = nil
	// The agent side without a machine identity, and with invalid parameters.
	m := w.cli()
	m.fail("", "", "agent", "request", "--host", "a.org", "h")
	_, _, mc := agentSetup(t, "forgejo=forgejo token@api.example.org")
	mc.fail("invalid handle", "", "agent", "request", "--host", "a.org", "Bad")
	mc.fail("invalid handle", "", "agent", "request", "--host", "a.org", "--window", "2h", "forgejo")
	mc.fail("flag provided", "", "agent", "request", "--nope")
}

// TestAgentFaults breaks every transport call, then every save, of an agent's registration (machine init with the
// registration on the owner's device), of a request with its approval and of the revocation, each in a fresh copy
// of the world (spec/23 §5).
func TestAgentFaults(t *testing.T) {
	t.Parallel()
	pre := newWorld(t)
	a := pre.cli()
	a.initAccount("alice")
	a.must("tok-123-not-a-secret\n", "item", "add", "--type", "api-key", "--title", "forgejo token", "--key")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	m := pre.cli()
	register := func(w *world) result {
		aa, mm := w.of(a), w.of(m)
		var reg result
		w.onSleep = func() bool {
			reg = aa.run(strings.ToLower(lastCode(mm.out.String(), "Machine fingerprint"))+"\n", "agent", "register",
				"--secret", "forgejo=forgejo token@api.example.org+plain")
			return false
		}
		r := mm.run("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
		w.onSleep = nil
		if reg.code != 0 {
			return reg
		}
		return r
	}
	ask := func(w *world) result {
		aa, mm := w.of(a), w.of(m)
		var dec result
		w.onSleep = func() bool {
			l := aa.run("", "agent", "list")
			match := requestLine.FindStringSubmatch(l.out)
			if l.code != 0 || match == nil {
				dec = l
				return false
			}
			dec = aa.run("", "agent", "approve", "--yes", match[1])
			return false
		}
		r := mm.run("", "agent", "request", "--host", "api.example.org", "--timeout", "4s", "forgejo")
		w.onSleep = nil
		if dec.code != 0 {
			return dec
		}
		return r
	}
	revoke := func(w *world) result { return w.of(a).run("", "agent", "revoke", "machine") }
	for _, f := range []fault{faultCall, faultSave} {
		t.Run("register/"+fmt.Sprint(f), func(t *testing.T) {
			t.Parallel()
			freshSweep(t, f, pre, register)
		})
	}
	base := pre.fork(t)
	if r := register(base); r.code != 0 {
		t.Fatalf("register: %s", r.err)
	}
	for _, f := range []fault{faultCall, faultSave} {
		t.Run("ask/"+fmt.Sprint(f), func(t *testing.T) {
			t.Parallel()
			freshSweep(t, f, base, ask)
		})
	}
	t.Run("revoke", func(t *testing.T) {
		t.Parallel()
		freshSweep(t, faultCall, base, revoke)
	})
}

// TestAgentAllowRules: --allow restricts a secret to methods and path patterns (spec/23 AG-16); the approval shows
// them, in plain mode marked as advisory.
func TestAgentAllowRules(t *testing.T) {
	t.Parallel()
	w, a, m := agentSetup(t, "forgejo=forgejo token@api.example.org")
	var machine logs.ID
	for id := range w.mbundles {
		machine = id
	}
	a.must("", "agent", "register", "--name", "claude-ci", "--secret", "forgejo=forgejo token@api.example.org+plain",
		"--allow", "forgejo=post:/api/v1/repos/me/x/issues/*/comments",
		"--allow", "forgejo=head,GET,get:/api/v1/repos/*/issues/**", shortID(machine))
	var listed string
	w.onSleep = func() bool {
		listed = a.must("", "agent", "list")
		a.must("", "agent", "approve", "--yes", requestLine.FindStringSubmatch(listed)[1])
		return false
	}
	m.must("", "agent", "request", "--host", "api.example.org", "forgejo")
	want := "allowed:     GET,HEAD /api/v1/repos/*/issues/**; POST /api/v1/repos/me/x/issues/*/comments " +
		"(advisory: the agent process holds the value)"
	if !strings.Contains(listed, want) {
		t.Fatalf("list lacks %q:\n%s", want, listed)
	}
}

// TestAgentBroker: a secret whose token a symbolon-broker mints (spec/23 AG-17): the record pins a machine this device
// compared, the approval carries a grant, and the agent side needs --broker to redeem it.
func TestAgentBroker(t *testing.T) {
	t.Parallel()
	w, a, m := agentSetup(t, "forgejo=forgejo token@api.example.org")
	var machine logs.ID
	for id := range w.mbundles {
		machine = id
	}
	// The agent's own machine is a machine this device compared; it stands in for the broker here.
	a.must("", "agent", "register", "--secret", "ci=@api.example.org+plain", "--broker", "ci="+shortID(machine)+":forgejo-ci",
		shortID(machine))
	var listed string
	approve := func() bool {
		listed = a.must("", "agent", "list")
		a.must("", "agent", "approve", "--yes", requestLine.FindStringSubmatch(listed)[1])
		return false
	}
	w.onSleep = approve
	m.fail("no broker is configured", "", "agent", "request", "--host", "api.example.org", "ci")
	if want := "secret:      forgejo-ci (short-lived token of symbolon-broker " + shortID(machine); !strings.Contains(listed, want) {
		t.Fatalf("list lacks %q:\n%s", want, listed)
	}
	w.onSleep = approve
	m.fail("did not issue", "", "agent", "request", "--host", "api.example.org", "--broker", "http://127.0.0.1:1", "ci")
	m.fail("must be https", "", "agent", "request", "--host", "api.example.org", "--broker", "ftp://b.example.org", "ci")
	m.fail("no such file", "", "agent", "request", "--host", "api.example.org", "--broker", "https://b.example.org",
		"--broker-ca", "/nonexistent", "ci")
	// A broker that is not compared on this device, revoked or that presents another key is refused.
	other := logs.NewID()
	w.mbundles[other] = crypto.GenerateAuthorityKeys().Bundle()
	a.fail("0 machines compared", "", "agent", "register", "--secret", "ci=@a.org", "--broker", "ci="+other.String()[:8]+":r",
		shortID(machine))
	w.mbundles[machine] = crypto.GenerateAuthorityKeys().Bundle()
	a.fail("another key", "", "agent", "register", "--secret", "ci=@a.org", "--broker", "ci="+shortID(machine)+":r",
		shortID(machine))
	w.mrevoked = append(w.mrevoked, machine)
	a.fail("0 machines compared", "", "agent", "register", "--secret", "ci=@a.org", "--broker", "ci="+shortID(machine)+":r")
}
