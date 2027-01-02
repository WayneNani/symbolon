package main

import (
	"bytes"
	"encoding/base32"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

var requestLine = regexp.MustCompile(`(?m)^Request ([0-9a-f]{8}) `)

// agentSetup: alice with a secret item and a machine that waits in 'machine init' while alice registers it as an
// agent with the given --secret values (spec/23 AG-1).
func agentSetup(t *testing.T, secrets ...string) (*world, *cli, *cli) {
	t.Helper()
	return agentSetupWith(t, nil, secrets...)
}

// agentSetupWith is agentSetup with more items: prep runs on alice's device before the registration.
func agentSetupWith(t *testing.T, prep func(a *cli), secrets ...string) (*world, *cli, *cli) {
	t.Helper()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("tok-123-not-a-secret\n", "item", "add", "--type", "api-key", "--title", "forgejo token", "--key")
	if prep != nil {
		prep(a)
	}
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
	res := m.run("", "agent", "request", "--host", "API.example.org", "--purpose", "push the tag", "forgejo")
	if res.code != 0 || res.out != "tok-123-not-a-secret\n" {
		t.Fatalf("value: %q (exit %d, %s)", res.out, res.code, res.err)
	}
	// AG-27: the agent side names the code and its fingerprint before the wait; the device shows the same.
	code, fp := lastCode(res.err, "Confirmation code"), lastCode(res.err, "Agent fingerprint")
	if !regexp.MustCompile(`^[0-9A-Z]{4}-[0-9A-Z]{4}$`).MatchString(code) || len(fp) != 34 ||
		strings.Index(res.err, "Confirmation code") > strings.Index(res.err, "Waiting for a decision") {
		t.Fatalf("stderr: %q", res.err)
	}
	for _, want := range []string{"agent:       claude-ci (fingerprint " + fp + ")", "code:        " + code + " ",
		"secret:      forgejo token (value, handle forgejo)",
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
	hasAll(t, "agent list", a.must("", "agent", "list"), "Agent claude-ci  machine ", "active")
	a.fail("0 agents match", "", "agent", "revoke", "claude")
	a.must("", "agent", "revoke", "claude-ci")
	if out := a.must("", "agent", "list"); strings.Contains(out, "claude-ci") {
		t.Fatalf("revoked agent listed: %q", out)
	}
	a.fail("cannot be restored", "", "trash", "restore", "claude-ci")
	writeRaw(t, a, "", &items.Plain{Type: items.TypeAgent, Title: "claude-ci", Agent: &items.AgentRecord{ID: items.ID{7},
		Kid: make([]byte, 32), Secrets: []items.AgentSecret{{Handle: "h", Item: items.ID{1}, Hosts: []string{"a.example.org"}}}}})
	hasAll(t, "without a machine", a.must("", "agent", "list"), "Agent claude-ci  machine ", "revoked")
	a.must("", "agent", "revoke", shortID(logs.ID{7})) // there is no machine: only the record goes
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
	// The history shows that the rights changed, without values (04 HI-6).
	hasAll(t, "history", a.must("", "item", "history", "claude-ci"), "agent")
	if out := a.must("", "item", "diff", "claude-ci", "--reveal"); !strings.Contains(out, "agent") ||
		!strings.Contains(out, "(secret)") || strings.Contains(out, "api.example.org") {
		t.Fatalf("diff: %s", out)
	}
	// The server lists another bundle for the pinned machine: a key change, refused.
	w.mbundles[machine] = crypto.GenerateAuthorityKeys().Bundle()
	a.fail("another key", "", "agent", "register", "--secret", "forgejo=forgejo token@api.example.org", shortID(machine))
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
		{"invalid --secret", []string{"agent", "register", "--secret", "a=tok@a.org/12h1s"}},
		{"more than 1h", []string{"agent", "register", "--secret", "a=tok@a.org+plain/1h1s"}},
		{"more than 1h", []string{"agent", "register", "--secret", "a=@a.org/2h", "--broker", "a=abcd:r"}},
		{"0 machines compared", []string{"agent", "register", "--secret", "a=@a.org/1h", "--broker", "a=abcd:r"}},
		{"no item nope", []string{"agent", "register", "--secret", "a=nope@a.org/12h"}},
		{"invalid host", []string{"agent", "register", "--secret", "a=tok@localhost"}},
		{"invalid --ttl", []string{"agent", "register", "--secret", "a=tok@a.org", "--expires", "x"}},
		{"no item nope", []string{"agent", "register", "--secret", "a=nope@a.org"}},
		{"has no value", []string{"agent", "register", "--secret", "a=empty@a.org"}},
		{"shorter than 16 bytes", []string{"agent", "register", "--secret", "a=pin@a.org"}},
		{"given twice", []string{"agent", "register", "--secret", "a=tok@a.org", "--secret", "a=tok@b.org"}},
		{"timed out", []string{"agent", "register", "--secret", "a=tok@a.org"}}, // waits for a machine (05 MA-7)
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
		{"add +plain", []string{"agent", "register", "--secret", "a=tok#totp@a.org"}},
		{"releases a TOTP code and has --allow", []string{"agent", "register", "--secret", "a=tok#totp@a.org+plain",
			"--allow", "a=GET:/x"}},
		{"has a --broker and #totp", []string{"agent", "register", "--secret", "a=#totp@a.org", "--broker", "a=abcd:r"}},
		{"names no item", []string{"agent", "register", "--secret", "a=#totp@a.org+plain"}},
		{`item "tok" has no TOTP configuration`, []string{"agent", "register", "--secret", "a=tok#totp@a.org+plain"}},
	} {
		a.fail(tc.want, "", tc.args...)
	}
	// A short value with +plain is accepted with a note (PX-12); here the registration stops later.
	if r := a.fail("timed out", "", "agent", "register", "--secret", "a=pin@a.org+plain"); !strings.Contains(r.err,
		"requests through symbolon-proxy will be refused") {
		t.Fatalf("no note: %q", r.err)
	}
	if r := a.fail("timed out", "", "agent", "register", "--secret", "a=tok@a.org"); strings.Contains(r.err,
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
	wc, _, mc := agentSetup(t, "forgejo=forgejo token@api.example.org")
	if r := mc.fail("invalid handle", "", "agent", "request", "--host", "a.org", "Bad"); strings.Contains(r.err,
		"Confirmation code") || strings.Contains(r.err, "Waiting") {
		t.Errorf("a request never stored is announced: %q", r.err)
	}
	wc.down = true
	if r := mc.fail("connection refused", "", "agent", "request", "--host", "api.example.org", "forgejo"); strings.Contains(
		r.err, "Confirmation code") {
		t.Errorf("unreachable server: %q", r.err)
	}
	wc.down = false
	mc.fail("invalid handle", "", "agent", "request", "--host", "a.org", "--window", "13h", "forgejo")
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

// sshBroker is a broker over TLS that answers every redemption with an SSH token (AG-21) for want, sealed with the
// keys of the agent's own machine (it stands in for the broker as in TestAgentBroker).
func sshBroker(t *testing.T, m *cli, want *crypto.SSHKey) (url, ca string) {
	t.Helper()
	var out, errb bytes.Buffer
	e := m.env("", &out, &errb)
	h, err := homeDir(e)
	if err != nil {
		t.Fatal(err)
	}
	mach, err := openMachine(e, h)
	if err != nil {
		t.Fatal(err)
	}
	keys, id := mach.Identity().Keys(), mach.Identity().ID()
	cak, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		red, err := agent.DecodeRedemption(body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		now := uint64(e.now().Unix())
		line, _ := cak.SignSSHCertificate(want.PublicBlob(), crypto.SSHCertSpec{Type: crypto.SSHCertUser, KeyID: "k",
			Serial: 7, Principals: []string{"deploy"}, ValidAfter: now - 60, ValidBefore: now + 60})
		rules := []items.SSHHostRule{{Key: cak.PublicBlob(), CA: true}}
		info, _ := crypto.ParseSSHCertificate(line)
		value := (&agent.SSHToken{V: 1, Cert: info.Blob, Hosts: rules}).Encode()
		g := &agent.Grant{Account: mach.State().Trust.Account.Account, Agent: red.Agent, Request: red.Request, Broker: id}
		tok, _ := agent.SealToken(keys, keys.Bundle(), g, value, now+60)
		_, _ = w.Write((&agent.Redeemed{V: agent.Version, Bundle: keys.Bundle().Bytes(), Token: tok}).Encode())
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, ca
}

// TestSSHMode: proxy mode keeps the key in symbolon-proxy's agent, restricted to the role's host keys.
func TestSSHMode(t *testing.T) {
	t.Parallel()
	if mode, allowed := sshMode(agent.ModeProxy); !strings.Contains(mode, "symbolon-proxy") ||
		!strings.Contains(allowed, "host keys of the broker role") {
		t.Fatal(mode, allowed)
	}
}

// TestAgentSSH: a secret of an SSH broker role (AG-20): the approval shows host and key fingerprint, plain mode
// writes the request's key and the broker's certificate (AG-22); a certificate for another key is refused.
func TestAgentSSH(t *testing.T) { //nolint:paralleltest // newAgentSSHKey is global
	w, a, m := agentSetup(t, "forgejo=forgejo token@api.example.org")
	var machine logs.ID
	for id := range w.mbundles {
		machine = id
	}
	a.must("", "agent", "register", "--secret", "web=@web-01.example.org+plain", "--broker-ssh",
		"web="+shortID(machine)+":deploy-ssh", shortID(machine))
	key, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	old := newAgentSSHKey
	t.Cleanup(func() { newAgentSSHKey = old })
	newAgentSSHKey = func() *crypto.SSHKey { return key }
	var listed string
	approve := func() bool {
		listed = a.must("", "agent", "list")
		a.must("", "agent", "approve", "--yes", requestLine.FindStringSubmatch(listed)[1])
		return false
	}
	w.onSleep = approve
	url, ca := sshBroker(t, m, key)
	dir := t.TempDir()
	res := m.run("", "agent", "request", "--host", "web-01.example.org", "--broker", url, "--broker-ca", ca, "--ssh",
		dir, "web")
	if res.code != 0 || res.out != "" || !strings.Contains(res.err, "id_ed25519-cert.pub (serial 7, valid until") {
		t.Fatalf("request: %d %q %q", res.code, res.out, res.err)
	}
	for _, want := range []string{"secret:      deploy-ssh (SSH certificate of symbolon-broker " + shortID(machine) +
		" for host web-01.example.org, handle web)", "ssh key:     " + key.Fingerprint(),
		"mode:        key and certificate to the agent process", "host advisory"} {
		if !strings.Contains(listed, want) {
			t.Errorf("list lacks %q:\n%s", want, listed)
		}
	}
	st, err := os.Stat(filepath.Join(dir, "id_ed25519"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key: %v", err)
	}
	cert, err := os.ReadFile(filepath.Join(dir, "id_ed25519-cert.pub"))
	if err != nil || !strings.HasPrefix(string(cert), crypto.SSHTypeEd25519Cert+" ") {
		t.Fatalf("certificate: %v", err)
	}
	// The broker certifies another key: the token is refused and nothing is written.
	other, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	url, ca = sshBroker(t, m, other)
	dir = t.TempDir()
	w.onSleep = approve
	m.fail("grant", "", "agent", "request", "--host", "web-01.example.org", "--broker", url, "--broker-ca", ca,
		"--ssh", dir, "web")
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("written: %v", ents)
	}
	// A directory that cannot be created (a file is in the way).
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w.onSleep = approve
	url, ca = sshBroker(t, m, key)
	m.fail("not a directory", "", "agent", "request", "--host", "web-01.example.org", "--broker", url, "--broker-ca",
		ca, "--ssh", filepath.Join(file, "x"), "web")
	// --ssh for a secret with a value: the device refuses the request; the agent times out.
	w.onSleep = func() bool {
		if out := a.must("", "agent", "list"); !strings.Contains(out, "refused: ") {
			t.Errorf("not refused: %q", out)
		}
		return true
	}
	m.fail("no decision", "", "agent", "request", "--host", "api.example.org", "--timeout", "4s", "--ssh", dir,
		"forgejo")
	// --broker-ssh with --allow rules, twice for one handle.
	a.fail("--allow rules", "", "agent", "register", "--secret", "web=@web-01.example.org", "--allow", "web=GET:/",
		"--broker-ssh", "web="+shortID(machine)+":r", shortID(machine))
	a.fail("names handle web twice", "", "agent", "register", "--secret", "web=@web-01.example.org", "--broker",
		"web="+shortID(machine)+":r", "--broker-ssh", "web="+shortID(machine)+":s", shortID(machine))
}

// TestAddBrokersKinds: every --broker-ssh marks its secret as SSH, every --broker does not, in any number.
func TestAddBrokersKinds(t *testing.T) {
	specs := []secretSpec{{handle: "a"}, {handle: "b"}, {handle: "c"}, {handle: "d"}}
	if err := addBrokers(specs, []string{"a=m1:r", "b=m2:r"}, []string{"c=m3:s", "d=m4:s"}); err != nil {
		t.Fatal(err)
	}
	if specs[0].ssh || specs[1].ssh || !specs[2].ssh || !specs[3].ssh {
		t.Fatalf("%+v", specs)
	}
}

// agentTOTPKey is the base32 TOTP key of the login in TestAgentTOTP (a well-known example key, not a secret).
const agentTOTPKey = "JBSWY3DPEHPK3PXP"

// TestAgentTOTP: a secret with #totp releases the current one-time code of the item, never its key (spec/23
// AG-23…AG-26): the dialog says so, the agent prints the code, and the window ends with the code's period.
func TestAgentTOTP(t *testing.T) {
	t.Parallel()
	w, a, m := agentSetupWith(t, func(a *cli) {
		a.must(agentTOTPKey+"\n", "item", "add", "--type", "login", "--title", "pypi login", "--totp")
	}, "otp=pypi login#totp@pypi.example.org+plain/1m")
	key, err := base32.StdEncoding.DecodeString(agentTOTPKey)
	if err != nil {
		t.Fatal(err)
	}
	var listed, want string
	var rest uint64
	var approved result
	w.onSleep = func() bool {
		listed = a.must("", "agent", "list")
		id := requestLine.FindStringSubmatch(listed)[1]
		code, r, err := agent.TOTPCode(&items.TOTP{Secret: key}, uint64(w.clock))
		if err != nil {
			t.Fatal(err)
		}
		want, rest = code, r
		approved = a.run("yes\n", "agent", "approve", id)
		return false
	}
	r := m.run("", "agent", "request", "--host", "pypi.example.org", "--purpose", "publish", "otp")
	if r.code != 0 || r.out != want+"\n" || len(want) != 6 {
		t.Fatalf("request: %d %q %q", r.code, r.out, r.err)
	}
	valid := time.Duration(min(rest, 60)) * time.Second
	if !strings.Contains(r.err, "one-time code (TOTP), valid for at most "+valid.String()+"\n") {
		t.Errorf("stderr: %q", r.err)
	}
	for _, s := range []string{"secret:      one-time code (TOTP) from pypi login (the TOTP key stays on this device, " +
		"handle otp)", "destination: pypi.example.org", "plaintext to the agent process",
		"window:      until the code's period ends, at most 1m0s", "the code for the destination (advisory"} {
		if !strings.Contains(listed, s) {
			t.Errorf("list lacks %q:\n%s", s, listed)
		}
	}
	// The key is in no output of either side.
	if approved.code != 0 {
		t.Fatalf("approve: %q", approved.err)
	}
	for _, out := range []string{listed, r.out, r.err, approved.out, approved.err} {
		if strings.Contains(out, agentTOTPKey) || strings.Contains(out, string(key)) {
			t.Fatalf("the TOTP key is in an output: %q", out)
		}
	}
}
