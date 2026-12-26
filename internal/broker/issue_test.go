package broker

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/machinehost"
	"github.com/WayneNani/symbolon/testing/harness/machineworld"
)

// setup returns a world with the test policy, a broker with a fake DB and a loaded policy.
func setup(t *testing.T) (*world, *Broker, *fakeDB) {
	t.Helper()
	w := newWorld(t)
	w.seed(policyJSON(nil))
	db := &fakeDB{}
	b := w.broker(db, &fetcher{body: jwks2()})
	ok(t, b.RefreshPolicy(context.Background()))
	return w, b, db
}

func jobKey(t *testing.T) *crypto.SSHKey {
	t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	ok(t, err)
	return k
}

func TestExchange(t *testing.T) {
	w, b, db := setup(t)
	ctx := context.Background()
	key := jobKey(t)
	w.Clock.Store(t0 + 10)
	rec := &Record{}
	resp, err := b.Exchange(ctx, token(nil), Request{Role: "deploy", SSHPublicKey: key.AuthorizedKey("")}, rec)
	ok(t, err)
	if resp.V != 1 || resp.Role != "deploy" || len(resp.ID) != 32 || rec.ID != resp.ID {
		t.Fatalf("%+v", resp)
	}
	if len(resp.Secrets) != 1 || resp.Secrets[0].Env != "API_KEY" || resp.Secrets[0].Value != "k-123" {
		t.Fatal("secrets")
	}
	pg := resp.Postgres
	if pg.Host != "127.0.0.1" || pg.Port != 5432 || pg.Database != "app" || !strings.HasPrefix(pg.User, RolePrefix) ||
		len(pg.Password) != 43 || pg.SSLMode != TLSDisable || pg.ExpiresAt != t0+10+900 {
		t.Fatalf("%+v", pg)
	}
	if len(db.created) != 1 {
		t.Fatal(db.created)
	}
	u := db.created[0]
	if u.Name != pg.User || u.ConnLimit != 5 || u.Roles[0] != "app_rw" || u.Comment != "symbolon-broker "+resp.ID ||
		!strings.HasPrefix(u.Verifier, "SCRAM-SHA-256$4096:") || strings.Contains(u.Verifier, pg.Password) {
		t.Fatalf("%+v", u)
	}
	if c := db.conns[0]; c.User != "broker_admin" || c.Password != "admin-pw" || c.Target.Name != "app" {
		t.Fatalf("%+v", c)
	}
	info, err := crypto.ParseSSHCertificate(resp.SSH.Certificate)
	ok(t, err)
	if info.Type != "user" || info.KeyID != "symbolon-broker:"+resp.ID+":deploy" || info.Principals[0] != "deploy" ||
		info.ValidAfter != uint64(t0+10-60) || info.ValidBefore != uint64(t0+10+600) ||
		info.CriticalOptions["source-address"] != "192.0.2.0/24" ||
		info.CriticalOptions["force-command"] != "/usr/bin/deploy" || len(info.Extensions) != 1 ||
		string(info.Key) != string(key.PublicBlob()) || info.Serial != resp.SSH.Serial {
		t.Fatalf("%+v", info)
	}
	if rec.Issuer != "github" || rec.Claims["repository"] != "example/web" || rec.PGRole != pg.User ||
		rec.SSH.Serial != resp.SSH.Serial || rec.Secrets[0] != "symbolon://broker/API_KEY" || rec.Token == "" {
		t.Fatalf("%+v", rec)
	}
	// The templates were checked once; a second issuance does not check them again.
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = "j2" }),
		Request{Role: "deploy", SSHPublicKey: key.AuthorizedKey("")}, &Record{})
	ok(t, err)
	if db.templates != 1 {
		t.Fatal(db.templates)
	}
}

// TestExchangeForbidden: tokens of other repositories, branches or issuers get nothing (B2, BR-23).
func TestExchangeForbidden(t *testing.T) {
	w, b, _ := setup(t)
	ctx := context.Background()
	w.Clock.Store(t0 + 10)
	for name, c := range map[string]struct {
		raw  string
		role string
	}{
		"unknown role":     {token(nil), "admin"},
		"other repository": {token(func(_, c map[string]any) { c["repository"] = "evil/web" }), "deploy"},
		"other branch":     {token(func(_, c map[string]any) { c["ref"] = "refs/heads/dev" }), "deploy"},
		"role of forgejo": {sign(map[string]any{"alg": "RS256", "kid": "r1"}, claims(), "RS256"),
			"forgejo-build"},
		"forgejo token for a github role": {sign(map[string]any{"alg": "RS256", "kid": "f1"},
			func() map[string]any { c := claims(); c["iss"] = fjIssuer; return c }(), "RS256-2"), "deploy"},
	} {
		_, err := b.Exchange(ctx, c.raw, Request{Role: c.role}, &Record{})
		want(t, err, ErrForbidden)
		_ = name
	}
	// The forgejo role works with a forgejo token.
	_, err := b.Exchange(ctx, sign(map[string]any{"alg": "RS256", "kid": "f1"},
		func() map[string]any { c := claims(); c["iss"] = fjIssuer; c["ref"] = "refs/heads/x"; return c }(), "RS256-2"),
		Request{Role: "forgejo-build"}, &Record{})
	ok(t, err)
}

// TestExchangeReplay: a token is exchanged once; a forbidden or malformed request does not use it up (B5).
func TestExchangeReplay(t *testing.T) {
	w, b, _ := setup(t)
	ctx := context.Background()
	w.Clock.Store(t0 + 10)
	raw := token(nil)
	_, err := b.Exchange(ctx, raw, Request{Role: "admin"}, &Record{})
	want(t, err, ErrForbidden)
	_, err = b.Exchange(ctx, raw, Request{Role: "secrets-only", SSHPublicKey: "x"}, &Record{})
	want(t, err, ErrRequest)
	_, err = b.Exchange(ctx, raw, Request{Role: "secrets-only"}, &Record{})
	ok(t, err)
	_, err = b.Exchange(ctx, raw, Request{Role: "secrets-only"}, &Record{})
	want(t, err, ErrToken)
	// A token that is the same signing input with an ES256 signature malleated is the same token.
	es := token(func(h, c map[string]any) { h["alg"], h["kid"], c["jti"] = "ES256", "e1", "es" })
	_, err = b.Exchange(ctx, es, Request{Role: "secrets-only"}, &Record{})
	ok(t, err)
	_, err = b.Exchange(ctx, malleate(es), Request{Role: "secrets-only"}, &Record{})
	want(t, err, ErrToken)
	// Replays do not count against the role's limit (2 per hour): one more token is still issued.
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = "3" }), Request{Role: "secrets-only"},
		&Record{})
	want(t, err, ErrRateLimited)
}

func TestRateLimit(t *testing.T) {
	w, b, _ := setup(t)
	ctx := context.Background()
	w.Clock.Store(t0 + 10)
	for i := 0; i < 2; i++ {
		_, err := b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = i }), Request{Role: "secrets-only"}, &Record{})
		ok(t, err)
	}
	_, err := b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 3 }), Request{Role: "secrets-only"}, &Record{})
	want(t, err, ErrRateLimited)
	// An hour later the window has moved.
	w.Clock.Add(3600)
	ok(t, b.RefreshPolicy(ctx))
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) {
		c["jti"], c["iat"], c["nbf"], c["exp"] = 4, t0+3600, t0+3600, t0+3900
	}), Request{Role: "secrets-only"}, &Record{})
	ok(t, err)
	r := &RoleRates{}
	now := time.Unix(t0, 0)
	if !r.Allow("x", 1, now) || r.Allow("x", 1, now.Add(time.Hour-time.Second)) || !r.Allow("x", 1, now.Add(time.Hour)) {
		t.Fatal("sliding hour")
	}
	g := newBucket(2, 2)
	for i, want := range []bool{true, true, false} {
		if g.allow(now) != want {
			t.Fatalf("bucket %d", i)
		}
	}
	if !g.allow(now.Add(500 * time.Millisecond)) {
		t.Fatal("refill")
	}
}

// TestPolicySource: the policy comes from the vault; a missing, ambiguous or invalid revision fails closed (BR-7,
// B7); a fetch error keeps the policy until it is older than policy_max_age (BR-6).
func TestPolicySource(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	b := w.broker(&fakeDB{}, &fetcher{body: jwks2()})
	_, err := b.Policy()
	want(t, err, ErrUnavailable)
	// No policy item yet.
	w.Put(machineworld.APIKey("API_KEY", "k-123"))
	want(t, b.RefreshPolicy(ctx), ErrPolicy)
	w.seed(policyJSON(nil))
	ok(t, b.RefreshPolicy(ctx))
	p, err := b.Policy()
	ok(t, err)
	// A narrowing revision with a typo replaces the policy with nothing.
	w.Put(machineworld.APIKey("policy", `{"v":1,"audience":"x","roles":[{"name":"deploy"}]}`))
	want(t, b.RefreshPolicy(ctx), ErrPolicy)
	_, err = b.Policy()
	want(t, err, ErrPolicy)
	w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) { m["roles"] = []any{role(m, 1)} })))
	ok(t, b.RefreshPolicy(ctx))
	p2, err := b.Policy()
	ok(t, err)
	if p2.Hash == p.Hash || len(p2.Roles) != 1 {
		t.Fatal("new revision")
	}
	// The policy ages without live fetches: a transport that fails keeps it until policy_max_age.
	w.Route = func() (sync.Transport, error) { return nil, errors.New("refused") }
	if err := b.RefreshPolicy(ctx); err == nil {
		t.Fatal("refused dial")
	}
	w.Clock.Add(int64(DefaultPolicyMaxAge / time.Second))
	_, err = b.Policy()
	ok(t, err)
	w.Clock.Add(1)
	_, err = b.Policy()
	want(t, err, ErrUnavailable)
	// From the machine cache (server unreachable) the policy is used but does not get younger.
	w.Route = func() (sync.Transport, error) { return nil, machine.ErrUnreachable }
	ok(t, b.RefreshPolicy(ctx))
	_, err = b.Policy()
	want(t, err, ErrUnavailable)
	w.Route = nil
	ok(t, b.RefreshPolicy(ctx))
	_, err = b.Policy()
	ok(t, err)
	// An issuer CA that does not resolve makes the policy invalid.
	w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) { issuerOf(m, 1)["ca"] = "symbolon://broker/nope" })))
	want(t, b.RefreshPolicy(ctx), ErrPolicy)
	w.Put(&items.Plain{Type: items.TypeNote, Title: "forgejo-ca", Fields: []items.Field{{Kind: items.KindText,
		Label: "value", Value: "-----BEGIN CERTIFICATE-----"}}})
	w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) {
		issuerOf(m, 1)["ca"] = "symbolon://broker/forgejo-ca"
	})))
	ok(t, b.RefreshPolicy(ctx))
	p3, _ := b.Policy()
	if string(p3.Issuers[1].CAPEM) != "-----BEGIN CERTIFICATE-----" {
		t.Fatal("CA bundle")
	}
	// A configured max age.
	b.PolicyMaxAge = time.Minute
	w.Clock.Add(61)
	_, err = b.Policy()
	want(t, err, ErrUnavailable)
}

// TestPolicyOwnKeys: the broker never hands out its own keys or a private key as a static secret (BR-13, B12),
// also when the policy names them by id instead of by title.
func TestPolicyOwnKeys(t *testing.T) {
	w, b, _ := setup(t)
	ctx := context.Background()
	w.Clock.Store(t0 + 10)
	ca := w.IDs["ssh-ca"].String()[:16]
	admin := w.IDs["pg-admin"].String()[:16]
	w.Put(sshKeyItem("deploy-key", testCA(), ""))
	for i, ref := range []string{"symbolon://broker/id:" + ca, "symbolon://broker/id:" + admin,
		"symbolon://broker/deploy-key"} {
		w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) {
			role(m, 1)["secrets"] = []any{secretOf("X", ref)}
		})))
		ok(t, b.RefreshPolicy(ctx))
		b.Rates = &RoleRates{}
		_, err := b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = i }), Request{Role: "secrets-only"},
			&Record{})
		want(t, err, ErrUpstream)
	}
	// The adapter credentials of the agent roles, named by id (BR-38, B23).
	w.Put(loginItem("agent-bot", "agent-bot", botPassword))
	w.Put(machineworld.APIKey("gh-key", ghKeyPEM()))
	w.Put(machineworld.APIKey("idp-secret", idpSecret))
	for i, title := range []string{"agent-bot", "gh-key", "idp-secret"} {
		ref := "symbolon://broker/id:" + w.IDs[title].String()[:16]
		w.Put(machineworld.APIKey("policy", agentPolicy(svcURL, func(m map[string]any) {
			role(m, 1)["secrets"] = []any{secretOf("X", ref)}
		})))
		ok(t, b.RefreshPolicy(ctx))
		b.Rates = &RoleRates{}
		_, err := b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 10 + i }), Request{Role: "secrets-only"},
			&Record{})
		want(t, err, ErrUpstream)
	}
}

// TestExchangeFailures: missing items, Postgres failures, CA problems, keys and the policy's state.
func TestExchangeFailures(t *testing.T) {
	ctx := context.Background()
	key := jobKey(t)
	n := 0
	try := func(b *Broker, req Request) error {
		n++
		b.Rates = &RoleRates{}
		_, err := b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = n }), req, &Record{})
		return err
	}
	deploy := Request{Role: "deploy", SSHPublicKey: key.AuthorizedKey("")}

	w, b, db := setup(t)
	w.Clock.Store(t0 + 10)
	want(t, try(b, Request{Role: "deploy"}), ErrRequest)
	want(t, try(b, Request{Role: "deploy", SSHPublicKey: "ssh-ed25519 AAAA"}), ErrRequest)
	for _, op := range []string{"templates", "live", "create"} { // the template check is cached once it passed
		db.fail = map[string]error{op: errors.New(op)}
		want(t, try(b, deploy), ErrUpstream)
	}
	db.fail = nil
	db.live = 3
	want(t, try(b, deploy), ErrUnavailable)
	db.live = 0
	b.DB = nil
	want(t, try(b, deploy), ErrUnavailable)
	b.DB = db

	// Items that are missing, ambiguous or incomplete; each case restores the world.
	for _, c := range []struct {
		name          string
		break_, fixup func()
	}{
		{"no secret", func() { w.del("API_KEY") }, func() { w.Put(machineworld.APIKey("API_KEY", "k-123")) }},
		{"two secrets", func() { w.PutAs("API_KEY-2", machineworld.APIKey("API_KEY", "other")) },
			func() { w.PutAs("API_KEY-2", &items.Plain{Type: items.TypeTombstone}) }},
		{"admin without user", func() { w.Put(machineworld.APIKey("pg-admin", "admin-pw")) },
			func() { w.Put(loginItem("pg-admin", "broker_admin", "admin-pw")) }},
		{"bad CA key", func() { w.Put(sshKeyItem("ssh-ca", "garbage", "")) }, func() {}},
		{"small RSA CA", func() { w.Put(sshKeyItem("ssh-ca", rsaCA(2048), "")) }, func() {}},
		{"CA without key field", func() { w.Put(machineworld.APIKey("ssh-ca", "x")) }, func() {}},
	} {
		c.break_()
		if err := try(b, deploy); !errors.Is(err, ErrUpstream) {
			t.Errorf("%s: %v", c.name, err)
		}
		c.fixup()
	}
	// An RSA CA of 3072 bits and a passphrase-protected CA work.
	w.Put(sshKeyItem("ssh-ca", rsaCA(3072), ""))
	ok(t, try(b, deploy))
	enc, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	w.Put(sshKeyItem("ssh-ca", enc.MarshalOpenSSH("ca", []byte("pass")), "pass"))
	ok(t, try(b, deploy))
	// The Postgres CA bundle is passed on; a missing one fails.
	w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) { targetOf(m)["ca"] = "symbolon://broker/pg-ca" })))
	ok(t, b.RefreshPolicy(ctx))
	want(t, try(b, deploy), ErrUpstream)
	w.Put(machineworld.APIKey("pg-ca", "PEM"))
	ok(t, try(b, deploy))
	if string(db.conns[len(db.conns)-1].CAPEM) != "PEM" {
		t.Fatal("CA bundle")
	}
	// A static secret whose item is gone.
	w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) {
		role(m, 1)["secrets"] = []any{secretOf("X", "symbolon://broker/missing")}
	})))
	ok(t, b.RefreshPolicy(ctx))
	want(t, try(b, Request{Role: "secrets-only"}), ErrUpstream)
	// A field that is absent; a field by label.
	w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) {
		role(m, 1)["secrets"] = []any{secretOf("X", "symbolon://broker/API_KEY/nope")}
	})))
	ok(t, b.RefreshPolicy(ctx))
	want(t, try(b, Request{Role: "secrets-only"}), ErrUpstream)
	// The server is unreachable without a cache entry for another vault name: unavailable.
	w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) {
		role(m, 1)["secrets"] = []any{secretOf("X", "symbolon://other/API_KEY")}
	})))
	ok(t, b.RefreshPolicy(ctx))
	want(t, try(b, Request{Role: "secrets-only"}), ErrUpstream) // no grant named "other"
	src := b.Source
	for _, e := range []error{machine.ErrNoCache, machine.ErrExpired, machine.ErrUnreachable} {
		b.Source = errSource{Source: src, name: "other", err: e}
		want(t, try(b, Request{Role: "secrets-only"}), ErrUnavailable)
	}
	b.Source = src

	// No policy: unavailable before any token is looked at.
	b2 := w.broker(db, &fetcher{})
	want(t, try(b2, deploy), ErrUnavailable)
	// A broken token.
	_, err := b.Exchange(ctx, "x", Request{Role: "deploy"}, &Record{})
	want(t, err, ErrToken)
}

// TestReap: the reaper runs per target of the current policy; errors are collected.
func TestReap(t *testing.T) {
	w, b, db := setup(t)
	ctx := context.Background()
	db.reaped = []string{RolePrefix + "0011223344556677"}
	out, err := b.Reap(ctx)
	ok(t, err)
	if len(out["app"]) != 1 {
		t.Fatal(out)
	}
	db.fail = map[string]error{"reap": errors.New("down")}
	if _, err := b.Reap(ctx); err == nil {
		t.Fatal("reap error")
	}
	db.fail = nil
	w.Put(machineworld.APIKey("pg-admin", "no user"))
	if _, err := b.Reap(ctx); !errors.Is(err, ErrUpstream) {
		t.Fatal(err)
	}
	b.DB = nil
	if out, err := b.Reap(ctx); out != nil || err != nil {
		t.Fatal(out, err)
	}
	b2 := w.broker(db, &fetcher{})
	if out, err := b2.Reap(ctx); out != nil || err != nil {
		t.Fatal(out, err)
	}
}

// TestReplay: the cache refuses a live key, accepts it again after its time, sweeps when full and refuses when
// full of live keys (BR-22).
func TestReplay(t *testing.T) {
	c := &ReplayCache{Max: 2}
	now := time.Unix(t0, 0)
	k := func(b byte) [32]byte { return [32]byte{b} }
	ok(t, c.Insert(k(1), now.Add(time.Minute), now))
	if err := c.Insert(k(1), now.Add(time.Minute), now.Add(59*time.Second)); !errors.Is(err, ErrToken) {
		t.Fatal(err)
	}
	ok(t, c.Insert(k(2), now.Add(2*time.Minute), now))
	want(t, c.Insert(k(3), now.Add(time.Minute), now), ErrUnavailable)
	// After the first key expired, a sweep makes room.
	ok(t, c.Insert(k(3), now.Add(3*time.Minute), now.Add(time.Minute)))
	if c.Len() != 2 {
		t.Fatal(c.Len())
	}
	// An expired key may be inserted again.
	ok(t, c.Insert(k(2), now.Add(5*time.Minute), now.Add(4*time.Minute)))
	if (&ReplayCache{}).capacity() != MaxReplay {
		t.Fatal("default capacity")
	}
}

// malleate returns an ES256 token with the signature (r, n - s).
func malleate(raw string) string {
	i := strings.LastIndexByte(raw, '.')
	sig, _ := base64.RawURLEncoding.DecodeString(raw[i+1:])
	return raw[:i+1] + b64(malleated(sig))
}

var _ = logs.ID{}

// errSource fails the fetches of one vault name with err.
type errSource struct {
	machinehost.Source
	name string
	err  error
}

func (e errSource) Vault(ctx context.Context, name string) (machinehost.Vault, error) {
	if name == e.name {
		return machinehost.Vault{}, e.err
	}
	return e.Source.Vault(ctx, name)
}
