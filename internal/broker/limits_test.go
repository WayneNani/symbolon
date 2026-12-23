package broker

// Boundaries and exact reasons: tests that tell each check apart from the ones around it (mutation testing,
// docs/engineering.md testing standard 9).

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/oidc"
)

// Bounds of core/oidc that the tests probe through the broker (BR-15, BR-16, BR-20; OI-254).
const (
	maxJSONDepth = 16
	maxKeys      = 32
	maxKid       = 256
	maxHeader    = oidc.MaxHeader
	maxSignature = oidc.MaxSignature
	maxPayload   = oidc.MaxPayload
)

// maximal returns a policy at every upper limit of BR-8…BR-14.
func maximal() map[string]any {
	testKeys()
	var gh any
	_ = json.Unmarshal(jwks(), &gh)
	issuers := []any{}
	for i := 0; i < maxIssuers; i++ {
		name := strings.Repeat("i", issuerNameMax-1) + string(rune('a'+i))
		issuers = append(issuers, map[string]any{"name": name, "issuer": "https://ci" + string(rune('a'+i)) +
			".example.org/x", "jwks": gh, "max_lifetime": "6h"})
	}
	targets := []any{}
	for i := 0; i < maxTargets; i++ {
		targets = append(targets, map[string]any{"name": "t" + string(rune('a'+i)), "host": strings.Repeat("a", 253),
			"port": 1, "database": strings.Repeat("d", maxIdentifier), "admin": "symbolon://b/admin" + string(rune('a'+i)),
			"max_roles": 1})
	}
	cas := []any{}
	for i := 0; i < maxCAs; i++ {
		cas = append(cas, map[string]any{"name": "c" + string(rune('a'+i)), "key": "symbolon://b/ca" + string(rune('a'+i))})
	}
	patterns := make([]string, maxPatterns)
	for i := range patterns {
		patterns[i] = "p" + hex.EncodeToString([]byte{byte(i)})
	}
	secrets := []any{}
	for i := 0; i < maxSecrets; i++ {
		secrets = append(secrets, map[string]any{"env": "S" + strings.Repeat("X", i), "ref": "symbolon://b/s"})
	}
	templates := make([]string, maxTemplates)
	for i := range templates {
		templates[i] = "t" + string(rune('a'+i))
	}
	principals := make([]string, maxPrincipals)
	for i := range principals {
		principals[i] = strings.Repeat("p", maxPrincipal-2) + hex.EncodeToString([]byte{byte(i)})
	}
	roles := []any{map[string]any{"name": strings.Repeat("r", roleNameMax), "issuer": issuers[0].(map[string]any)["name"],
		"max_per_hour": maxPerHour, "claims": map[string]any{"repository": []string{"o/r"}, "ref": []string{"x"},
			"actor": patterns, "sha": []string{strings.Repeat("s", maxClaimValue)}},
		"secrets":  secrets,
		"postgres": map[string]any{"target": "ta", "roles": templates, "ttl": "12h", "connection_limit": maxConnLimit},
		"ssh": map[string]any{"ca": "ca", "principals": principals, "ttl": "1m",
			"source_addresses": repeat("192.0.2.0/24", maxSources), "force_command": strings.Repeat("f", maxForceCommand),
			"extensions": sshExtensions}}}
	for i := 1; i < maxRoles; i++ {
		roles = append(roles, map[string]any{"name": "r" + hex.EncodeToString([]byte{byte(i)}),
			"issuer": issuers[0].(map[string]any)["name"], "claims": map[string]any{"repository": []string{"o/*"},
				"environment": []string{"e*"}},
			"ssh": map[string]any{"ca": "ca", "principals": []string{"p"}}}) // a user certificate without options
	}
	return map[string]any{"v": 1, "audience": strings.Repeat("a", maxAudience), "issuers": issuers,
		"postgres": targets, "ssh_cas": cas, "roles": roles}
}

func TestPolicyLimits(t *testing.T) {
	b := mustJSON(maximal())
	p, err := ParsePolicy(b)
	ok(t, err)
	if len(p.Roles) != maxRoles || len(p.Issuers) != maxIssuers || len(p.Targets) != maxTargets ||
		len(p.CAs) != maxCAs {
		t.Fatal("counts")
	}
	r := p.Roles[strings.Repeat("r", roleNameMax)]
	if r.MaxPerHour != maxPerHour || r.Postgres.TTL != MaxCredentialTTL || r.SSH.TTL != minDuration ||
		p.Issuers[0].MaxLifetime != MaxLifetime || p.Targets["ta"].Port != 1 || p.Targets["ta"].MaxRoles != 1 {
		t.Fatalf("%+v", r)
	}
	if p.Roles["r01"].SSH.ForceCommand != "" {
		t.Fatal("force command")
	}
	// Exactly MaxPolicy bytes parse; one byte more is too large.
	small := mustJSON(map[string]any{"v": 1, "audience": "a"})
	exact := append(append([]byte(nil), small...), bytes.Repeat([]byte(" "), MaxPolicy-len(small))...)
	if _, err := ParsePolicy(exact); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePolicy(append(exact, ' ')); err == nil || err.Error() != ErrPolicy.Error()+": larger than 65536 bytes" {
		t.Fatal(err)
	}
	// Issuers in the other order (the duplicate checks compare for equality only); the role keeps its issuer.
	p, err = ParsePolicy([]byte(policyJSON(func(m map[string]any) {
		is := m["issuers"].([]any)
		m["issuers"] = []any{is[1], is[0]}
	})))
	ok(t, err)
	if p.Roles["forgejo-build"].Issuer.Name != "forgejo" || p.Roles["deploy"].Issuer.Name != "github" {
		t.Fatal("role issuers")
	}
	for name, c := range map[string]struct {
		mod  func(map[string]any)
		want string
	}{
		"version 0": {func(m map[string]any) { m["v"] = 0 }, "version 0"},
		"tls disable on a later name": {func(m map[string]any) { targetOf(m)["host"] = "zz.example.org" },
			"postgres app: tls disable needs a loopback host"},
		"scheme after https": {func(m map[string]any) { issuerOf(m, 1)["issuer"] = "wss://forgejo.example.org" },
			"issuer forgejo: not https"},
		"host only options, extensions": {func(m map[string]any) {
			s := sshOf(m)
			s["type"] = "host"
			delete(s, "force_command")
			s["source_addresses"], s["extensions"] = []string{"192.0.2.0/24"}, []string{"permit-pty"}
		}, "role deploy: a host certificate has no options or extensions"},
		"host only options, command": {func(m map[string]any) {
			s := sshOf(m)
			s["type"] = "host"
			delete(s, "extensions")
			s["source_addresses"], s["force_command"] = []string{"192.0.2.0/24"}, "x"
		}, "role deploy: a host certificate has no options or extensions"},
	} {
		_, err := ParsePolicy([]byte(policyJSON(c.mod)))
		if err == nil || err.Error() != ErrPolicy.Error()+": "+c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Names and hosts that start with the first character of their alphabet.
	for _, h := range []string{"Adb.example.org", "0db.example.org"} {
		if !hostName(h) {
			t.Error(h)
		}
	}
	// A role that issues only a certificate.
	_, err = ParsePolicy([]byte(policyJSON(func(m map[string]any) {
		delete(role(m, 0), "secrets")
		delete(role(m, 0), "postgres")
	})))
	ok(t, err)
	// The other documents: not JSON, duplicates, trailing data.
	for doc, want := range map[string]string{"{": "not strict JSON with known members",
		`{"v":1,"v":1}`: "not strict JSON with known members", `{"v":1} 1`: "not strict JSON with known members"} {
		if _, err := ParsePolicy([]byte(doc)); err == nil || err.Error() != ErrPolicy.Error()+": "+want {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

func TestCheckJSON(t *testing.T) {
	nest := func(n int, open, close string) []byte {
		return []byte(strings.Repeat(open, n) + "1" + strings.Repeat(close, n))
	}
	// maxJSONDepth+1 levels of arrays or objects are fine, one more is not.
	for _, c := range []struct {
		b  []byte
		ok bool
	}{
		{nest(maxJSONDepth, "[", "]"), true},
		{nest(maxJSONDepth+1, "[", "]"), false},
		{nest(maxJSONDepth, `{"a":`, "}"), true},
		{nest(maxJSONDepth+1, `{"a":`, "}"), false},
		{[]byte(`{"a":1} {}`), false},
		{[]byte(`{"a":1,"A":2}`), false},
		{[]byte(`[{"a":1},{"a":2}]`), true},
		{[]byte(`{"a":[1,`), false},
		{[]byte(`{"a":{"b":1,"b":2}}`), false},
	} {
		if err := oidc.CheckJSON(c.b, nil); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.b, err)
		}
	}
	// Lower-case names everywhere below the top, except inside an inline key set.
	if oidc.CheckJSON([]byte(`{"a":{"B":1}}`), lowerNames) == nil {
		t.Fatal("nested upper case")
	}
	if err := oidc.CheckJSON([]byte(`{"jwks":{"x5t#S256":1,"K":[{"A":1}]}}`), lowerNames); err != nil {
		t.Fatal(err)
	}
	if oidc.CheckJSON([]byte(`{"jwkz":{"x5t#S256":1}}`), lowerNames) == nil {
		t.Fatal("exception for another member")
	}
	if oidc.CheckJSON([]byte(`{"a":{"jwks":{"X":1}},"jwks":1}`), lowerNames) != nil {
		t.Fatal("jwks below the top")
	}
	// A key set fetched (lower == false) keeps its member names at every level.
	if err := oidc.CheckJSON([]byte(`{"keys":[{"x5t#S256":"a","N":1}]}`), nil); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyLimits(t *testing.T) {
	v := verifier(t)
	ctx := context.Background()
	reason := func(raw string) string {
		_, err := v.Verify(ctx, raw)
		if err == nil {
			return ""
		}
		return strings.TrimPrefix(err.Error(), ErrToken.Error()+": ")
	}
	// A token of exactly MaxToken bytes is accepted.
	base := token(nil)
	c := claims()
	c["pad"] = strings.Repeat("x", 4000)
	padded := sign(map[string]any{"alg": "RS256", "kid": "r1"}, c, "RS256")
	c["pad"] = strings.Repeat("x", 4000+(MaxToken-len(padded))*3/4)
	exact := sign(map[string]any{"alg": "RS256", "kid": "r1"}, c, "RS256")
	for len(exact) < MaxToken {
		c["pad"] = c["pad"].(string) + "x"
		exact = sign(map[string]any{"alg": "RS256", "kid": "r1"}, c, "RS256")
	}
	for len(exact) > MaxToken {
		c["pad"] = c["pad"].(string)[1:]
		exact = sign(map[string]any{"alg": "RS256", "kid": "r1"}, c, "RS256")
	}
	if len(exact) == MaxToken {
		if r := reason(exact); r != "" {
			t.Fatalf("token of MaxToken bytes: %s", r)
		}
	}
	// A header of exactly maxHeader bytes is accepted; a kid of maxKid bytes passes the header check.
	cj, _ := json.Marshal(claims())
	h := []byte(`{"alg":"RS256","kid":"r1"}`)
	h = append(h[:len(h)-1], append(bytes.Repeat([]byte(" "), maxHeader-len(h)), '}')...)
	if r := reason(signRaw(h, cj, "RS256")); r != "" {
		t.Fatalf("header of maxHeader bytes: %s", r)
	}
	for raw, want := range map[string]string{
		token(func(h, _ map[string]any) { h["kid"] = strings.Repeat("k", maxKid) }):  "unknown kid",
		token(func(h, _ map[string]any) { h["typ"] = "JWT2" }):                       "typ",
		token(func(_, c map[string]any) { c["aud"] = "a" }):                          "aud",
		token(func(_, c map[string]any) { c["aud"] = []string{"a"} }):                "aud",
		token(func(_, c map[string]any) { c["exp"] = int64(9_999_999_999_999_999) }): "lifetime",
	} {
		_ = base
		if r := reason(raw); r != want {
			t.Errorf("%s: got %q", want, r)
		}
	}
	// iat after exp, with the clock where neither is in the future.
	v.Now = func() time.Time { return time.Unix(t0+250, 0) }
	if r := reason(token(func(_, c map[string]any) { c["iat"], c["exp"] = t0+250, t0+240 })); r != "iat after exp" {
		t.Fatal(r)
	}
	// Long after the expiry.
	v.Now = func() time.Time { return time.Unix(t0+10_000, 0) }
	if r := reason(token(nil)); r != "expired" {
		t.Fatal(r)
	}
}

func TestKeySetBoundaries(t *testing.T) {
	testKeys()
	r := rsaJWKJSON("r1", rsaKey)
	ec := ecJWKJSON("e1", ecKey)
	with := func(m map[string]any, kv ...any) map[string]any {
		out := map[string]any{}
		for k, v := range m {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}
	// Exactly maxKeys keys and a kid of maxKid bytes are fine; keys without kid do not collide.
	keys := []any{}
	for i := 0; i < maxKeys-2; i++ {
		keys = append(keys, with(r, "kid", strings.Repeat("k", i+1)))
	}
	keys = append(keys, with(r, "kid", strings.Repeat("z", maxKid)), map[string]any{"kty": "OKP"})
	s, err := ParseKeySet(keySetJSON(keys...))
	ok(t, err)
	if s.Len() != maxKeys-1 {
		t.Fatal(s.Len())
	}
	if _, err := ParseKeySet(keySetJSON(r, map[string]any{"kty": "OKP"}, map[string]any{"kty": "OKP"})); err != nil {
		t.Fatal(err)
	}
	// Skipped: a use after "sig", a curve before "P-256"; rejected: an EC key that claims RS256, a P-384 key that
	// claims ES256, a member with a newline.
	for name, k := range map[string]any{"use tls": with(ec, "use", "tls"), "curve P-1": with(ec, "crv", "P-1")} {
		s, err := ParseKeySet(keySetJSON(r, k))
		if err != nil || s.Len() != 1 {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		k    any
		want string
	}{
		"EC claims RS256":    {with(ec, "alg", "RS256"), "alg contradicts the key type"},
		"P-384 claims ES256": {with(ec, "crv", "P-384", "alg", "ES256"), ""},
		"n with a newline":   {with(r, "n", r["n"].(string)[:10]+"\n"+r["n"].(string)[10:]), "member n"},
	} {
		_, err := ParseKeySet(keySetJSON(c.k))
		if c.want == "" {
			if !errors.Is(err, ErrKeySet) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || err.Error() != ErrKeySet.Error()+": "+c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseKeySet([]byte(`{}`)); err == nil || err.Error() != ErrKeySet.Error()+": members other than keys" {
		t.Fatal(err)
	}
	// Exactly MaxKeySet bytes.
	b := jwks()
	exact := append(append([]byte(nil), b[:len(b)-1]...), append(bytes.Repeat([]byte(" "), MaxKeySet-len(b)), '}')...)
	if _, err := ParseKeySet(exact); err != nil {
		t.Fatal(err)
	}
	// Fetched sets: no refresh of a known kid within the hour, also after the minimum retry; stale exactly then.
	now := time.Unix(t0, 0)
	f := &fetcher{body: jwks2()}
	k := &KeySets{Fetch: f.fetch, Now: func() time.Time { return now }}
	p, err := ParsePolicy([]byte(policyJSON(nil)))
	ok(t, err)
	ctx := context.Background()
	_, err = k.Key(ctx, p.Issuers[1], "f1")
	ok(t, err)
	now = now.Add(KeySetMinRetry + time.Second)
	_, err = k.Key(ctx, p.Issuers[1], "f1")
	ok(t, err)
	if f.n != 1 {
		t.Fatal(f.n)
	}
	f.err = errors.New("down")
	now = time.Unix(t0, 0).Add(KeySetMaxAge + time.Hour)
	if _, err := k.Key(ctx, p.Issuers[1], "f1"); err == nil || !strings.Contains(err.Error(), "is stale") {
		t.Fatal(err)
	}
	k2 := &KeySets{Fetch: f.fetch, Now: k.Now}
	if _, err := k2.Key(ctx, p.Issuers[1], "f1"); err == nil || !strings.Contains(err.Error(), "no key set") {
		t.Fatal(err)
	}
}

func TestBrokerDetails(t *testing.T) {
	w, b, db := setup(t)
	ctx := context.Background()
	w.clock.Store(t0 + 10)
	key := jobKey(t)
	req := Request{Role: "deploy", SSHPublicKey: key.AuthorizedKey("")}
	r1, err := b.Exchange(ctx, token(nil), req, &Record{})
	ok(t, err)
	r2, err := b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 2 }), req, &Record{})
	ok(t, err)
	// Fresh randomness per issuance: ids, serials, names, passwords, salts.
	if r1.ID == r2.ID || r1.SSH.Serial == r2.SSH.Serial || r1.Postgres.User == r2.Postgres.User ||
		r1.Postgres.Password == r2.Postgres.Password || db.created[0].Verifier[:40] == db.created[1].Verifier[:40] {
		t.Fatal("repeated random values")
	}
	if strings.Trim(r1.ID, "0") == "" || r1.SSH.Serial == 0 || strings.HasSuffix(r1.Postgres.User, "0000000000000000") {
		t.Fatal("zero random values")
	}
	// The template check runs again only for a new policy revision.
	if db.templates != 1 {
		t.Fatal(db.templates)
	}
	ok(t, b.RefreshPolicy(ctx))
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 3 }), req, &Record{})
	ok(t, err)
	if db.templates != 1 {
		t.Fatal("same revision checked again")
	}
	w.put(apiKey("policy", policyJSON(func(m map[string]any) { m["audience"] = audience })+" "))
	ok(t, b.RefreshPolicy(ctx))
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 4 }), req, &Record{})
	ok(t, err)
	if db.templates != 2 {
		t.Fatal("new revision not checked")
	}
	// Refused records carry the role and the policy revision; a missing public key says so.
	rec := &Record{}
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 5 }), Request{Role: "deploy"}, rec)
	if err == nil || !strings.Contains(err.Error(), "needs ssh_public_key") || rec.Role != "deploy" || len(rec.Policy) != 16 {
		t.Fatalf("%v %+v", err, rec)
	}
	// A target with more live users than allowed (the limit was lowered) is full.
	db.live = 4
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 6 }), req, &Record{})
	want(t, err, ErrUnavailable)
	db.live = 0
	// A user certificate without source addresses or forced command carries no critical options; the CA key is the
	// ssh-private-key field also when the item has a hidden field first.
	ca, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	w.put(&items.Plain{Type: items.TypeSSHKey, Title: "ssh-ca", Fields: []items.Field{{Kind: items.KindHidden,
		Value: "note"}, {Kind: items.KindSSHPrivateKey, Value: ca.MarshalOpenSSH("", nil)}}})
	w.put(apiKey("policy", policyJSON(func(m map[string]any) {
		delete(sshOf(m), "source_addresses")
		delete(sshOf(m), "force_command")
	})))
	ok(t, b.RefreshPolicy(ctx))
	r3, err := b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 7 }), req, &Record{})
	ok(t, err)
	info, err := crypto.ParseSSHCertificate(r3.SSH.Certificate)
	ok(t, err)
	if len(info.CriticalOptions) != 0 || string(info.CA) != string(ca.PublicBlob()) {
		t.Fatalf("%+v", info)
	}
	// An RSA CA above 3072 bits.
	w.put(sshKeyItem("ssh-ca", rsaCA(4096), ""))
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 8 }), req, &Record{})
	ok(t, err)
	// A missing CA item, a missing admin item: the reasons name them.
	w.del("ssh-ca")
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 9 }), req, &Record{})
	if err == nil || !strings.Contains(err.Error(), "ssh-ca matches 0 items") {
		t.Fatal(err)
	}
	w.put(sshKeyItem("ssh-ca", testCA(), ""))
	w.del("pg-admin")
	_, err = b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = 10 }), req, &Record{})
	if err == nil || !strings.Contains(err.Error(), "pg-admin matches 0 items") {
		t.Fatal(err)
	}
	if _, err := b.Reap(ctx); err == nil || !strings.Contains(err.Error(), "pg-admin matches 0 items") {
		t.Fatal(err)
	}
	// The policy item itself goes missing: the reason names it.
	w.del("policy")
	if err := b.RefreshPolicy(ctx); err == nil || !strings.Contains(err.Error(), "policy matches 0 items") {
		t.Fatal(err)
	}
	if _, err := b.Policy(); err == nil || !strings.Contains(err.Error(), "policy matches 0 items") {
		t.Fatal(err)
	}
	// A broker that never loaded one says so; a negative maximum age makes every policy stale.
	b2 := w.broker(db, &fetcher{})
	if _, err := b2.Policy(); err == nil || !strings.Contains(err.Error(), "no policy loaded yet") {
		t.Fatal(err)
	}
	w.put(apiKey("policy", policyJSON(nil)))
	ok(t, b2.RefreshPolicy(ctx))
	b2.PolicyMaxAge = -1
	_, err = b2.Policy()
	want(t, err, ErrUnavailable)
}

// TestOwnKeyByField: a static secret that names another field of the CA item is still the broker's key.
func TestOwnKeyByField(t *testing.T) {
	w, b, _ := setup(t)
	ctx := context.Background()
	w.clock.Store(t0 + 10)
	w.put(&items.Plain{Type: items.TypeSSHKey, Title: "ssh-ca", Fields: []items.Field{{Kind: items.KindSSHPrivateKey,
		Value: testCA()}, {Kind: items.KindText, Label: "comment", Value: "x"}}})
	w.put(apiKey("policy", policyJSON(func(m map[string]any) {
		role(m, 1)["secrets"] = []any{secretOf("X", "symbolon://broker/id:"+w.ids["ssh-ca"].String()[:16]+"/comment")}
	})))
	ok(t, b.RefreshPolicy(ctx))
	_, err := b.Exchange(ctx, token(nil), Request{Role: "secrets-only"}, &Record{})
	if err == nil || !strings.Contains(err.Error(), "is a key of the broker") {
		t.Fatal(err)
	}
}

func TestSmallParts(t *testing.T) {
	// Rate limits: an entry older than an hour is dropped; a lowered limit below the history denies.
	r := &RoleRates{}
	now := time.Unix(t0, 0)
	if !r.Allow("x", 1, now) || !r.Allow("x", 1, now.Add(2*time.Hour)) {
		t.Fatal("old entry")
	}
	for i := 0; i < 3; i++ {
		r.Allow("y", 3, now)
	}
	if r.Allow("y", 2, now) {
		t.Fatal("lowered limit")
	}
	// References: exactly MaxRef bytes and names of maxName bytes; a longer input is refused before splitting.
	n := strings.Repeat("a", maxName)
	exact := RefPrefix + n + "/" + n + "/" + n
	if len(exact) != MaxRef {
		t.Fatal(len(exact))
	}
	if _, err := ParseRef(exact); err != nil {
		t.Fatal(err)
	}
	long := exact + "x"
	if a := testing.AllocsPerRun(10, func() { _, _ = ParseRef(long) }); a != 0 {
		t.Fatalf("an oversized reference allocates (%v)", a)
	}
	// resolve picks the kind of the value field even when an earlier field sorts after it.
	r2, err := resolve([]machine.Secret{{Name: "a", Fields: []machine.Field{{Kind: "hidden", Value: "3"},
		{Kind: "api-key", Value: "2"}}}}, Ref{Vault: "v", Item: "a"})
	ok(t, err)
	if r2.Kind != "api-key" {
		t.Fatal(r2.Kind)
	}
	// Responses: a version 0, exactly the size limit.
	if _, err := DecodeResponse([]byte(`{"v":0,"id":"0","role":"r"}`), nil); !errors.Is(err, ErrResponse) {
		t.Fatal(err)
	}
	small := []byte(`{"v":1,"id":"0","role":"r"}`)
	exactResp := append(append([]byte(nil), small[:len(small)-1]...), append(bytes.Repeat([]byte(" "),
		MaxBody*64-len(small)), '}')...)
	if _, err := DecodeResponse(exactResp, nil); err != nil {
		t.Fatal(err)
	}
	// newPGUser: different names, passwords and salts.
	spec := &PGSpec{TTL: time.Minute, Roles: []string{"r"}}
	u1, p1 := newPGUser(spec, "00", now)
	u2, p2 := newPGUser(spec, "00", now)
	if u1.Name == u2.Name || p1 == p2 || strings.Split(u1.Verifier, "$")[1] == strings.Split(u2.Verifier, "$")[1] {
		t.Fatal("repeated values")
	}
	// Replay capacity: a negative capacity stays the given number.
	c := &ReplayCache{Max: -1}
	if c.capacity() != -1 {
		t.Fatal(c.capacity())
	}
}

func TestAuditDetails(t *testing.T) {
	var buf bytes.Buffer
	now := func() time.Time { return time.Unix(t0, 0) }
	a := NewAudit(now, nil, &buf)
	ok(t, a.Write(&Record{}))
	var rec Record
	ok(t, json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec))
	if rec.Prev != strings.Repeat("0", 64) || rec.Time != "2033-05-18T03:33:20Z" {
		t.Fatalf("%+v", rec)
	}
	// A line whose prev sorts above the right one breaks the chain.
	forged := []byte(`{"prev":"x"}` + "\n" + `{"prev":"` + strings.Repeat("f", 64) + `"}` + "\n")
	if _, err := VerifyChain(forged); err == nil {
		t.Fatal("forged prev")
	}
	if string(LastLine([]byte("\nb"))) != "b" {
		t.Fatal("LastLine")
	}
	if clean(strings.Repeat("a", maxAuditValue)) != strings.Repeat("a", maxAuditValue) || clean("a b") != "a b" {
		t.Fatal("clean")
	}
	// The first write error is the one returned.
	e1, e2 := errors.New("one"), errors.New("two")
	a2 := NewAudit(now, nil, errWriter{e1}, errWriter{e2})
	if err := a2.Write(&Record{}); !errors.Is(err, e1) {
		t.Fatal(err)
	}
}

type errWriter struct{ err error }

func (e errWriter) Write([]byte) (int, error) { return 0, e.err }

func TestHandlerDetails(t *testing.T) {
	h, audit, _ := server(t)
	// A body of exactly MaxBody bytes is read; one more is refused even if its first MaxBody+1 bytes are JSON.
	exact := `{"role":"deploy"` + strings.Repeat(" ", MaxBody-len(`{"role":"deploy"}`)) + "}"
	if c := post(h, ExchangePath, http.MethodPost, "Bearer x", exact).Code; c != 401 {
		t.Fatal(c)
	}
	over := `{"role":"deploy"}` + strings.Repeat(" ", MaxBody+1-len(`{"role":"deploy"}`))
	if c := post(h, ExchangePath, http.MethodPost, "Bearer x", over).Code; c != 400 {
		t.Fatal(c)
	}
	post(h, ExchangePath, http.MethodPost, "Basic eDp5", `{"role":"deploy"}`)
	lines := strings.Split(strings.TrimSpace(audit.String()), "\n")
	var last Record
	ok(t, json.Unmarshal([]byte(lines[len(lines)-1]), &last))
	if last.Reason != ErrToken.Error()+": no bearer token" {
		t.Fatal(last.Reason)
	}
	// The health answers.
	hh := healthHandler(func() bool { return true })
	for path, body := range map[string]string{"/healthz": `{"status":"ok"}`, "/readyz": `{"status":"ready"}`} {
		rec := httptest.NewRecorder()
		hh.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Body.String() != body {
			t.Errorf("%s: %s", path, rec.Body)
		}
	}
}

func TestRunDetails(t *testing.T) {
	dir := t.TempDir()
	// readFile: a missing file, a file of exactly the limit, one byte more, an empty file.
	if _, err := readFile(filepath.Join(dir, "nope"), 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "f")
	ok(t, os.WriteFile(f, []byte("0123456789"), 0o600))
	if b, err := readFile(f, 10); err != nil || len(b) != 10 {
		t.Fatal(err)
	}
	if _, err := readFile(f, 9); err == nil || err.Error() != "f is larger than 9 bytes" {
		t.Fatal(err)
	}
	ok(t, os.WriteFile(f, nil, 0o600))
	if _, err := readFile(f, 9); err == nil || err.Error() != "f is empty" {
		t.Fatal(err)
	}
	if _, err := readFile(dir, 9); err == nil || strings.Contains(err.Error(), "empty") {
		t.Fatal(err)
	}
	// Durations: the upper bound itself; text.
	if d, err := within("720h", 0, 0, 720*time.Hour); err != nil || d != 720*time.Hour {
		t.Fatal(err)
	}
	if _, err := within("x", 0, 0, time.Hour); err == nil || err.Error() != "not a duration" {
		t.Fatal(err)
	}
	// Messages of Main.
	var out, errOut bytes.Buffer
	env := Env{Stdout: &out, Stderr: &errOut, Now: time.Now}
	ctx := context.Background()
	for _, args := range [][]string{{"-config", "a", "b"}, {"check-policy", "a", "b"},
		{"healthcheck", "live", "-aaa", "127.0.0.1:1"}} {
		errOut.Reset()
		if Main(ctx, args, env) != 2 || !strings.Contains(errOut.String(), "usage: symbolon-broker") {
			t.Errorf("%v: %s", args, errOut.String())
		}
	}
	errOut.Reset()
	if Main(ctx, []string{"check-policy", filepath.Join(dir, "nope")}, env) != 1 ||
		!strings.Contains(errOut.String(), "symbolon-broker: open") {
		t.Fatal(errOut.String())
	}
	errOut.Reset()
	if Main(ctx, []string{"-config", filepath.Join(dir, "nope")}, env) != 1 ||
		!strings.Contains(errOut.String(), "no such file") {
		t.Fatal(errOut.String())
	}
	errOut.Reset()
	if Main(ctx, []string{"healthcheck", "live", "-addr", "127.0.0.1:1"}, env) != 1 ||
		!strings.Contains(errOut.String(), "healthcheck:") {
		t.Fatal(errOut.String())
	}
	// HTTPFetch: the messages of a bundle without certificates and of the system roots.
	srv := tlsServer(t, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write(make([]byte, MaxKeySet))
	}))
	if _, err := HTTPFetch(ctx, &Issuer{JWKSURL: srv.URL, CAPEM: []byte("x")}); err == nil ||
		!strings.Contains(err.Error(), "holds no PEM") {
		t.Fatal(err)
	}
	if _, err := HTTPFetch(ctx, &Issuer{JWKSURL: srv.URL}); err == nil || strings.Contains(err.Error(), "holds no PEM") {
		t.Fatal(err)
	}
	// The reaper's errors are logged.
	_, b, db := setup(t)
	db.fail = map[string]error{"reap": errors.New("db down")}
	var logs bytes.Buffer
	reap(ctx, b, slog.New(slog.NewJSONHandler(&logs, nil)))
	if !strings.Contains(logs.String(), "db down") {
		t.Fatal(logs.String())
	}
	// A server CA file that does not exist; a missing certificate and key.
	if _, err := serverRoots(filepath.Join(dir, "nope")); err == nil || !strings.Contains(err.Error(), "server_ca: open") {
		t.Fatal(err)
	}
	cf := &certFiles{cert: filepath.Join(dir, "c"), key: filepath.Join(dir, "k")}
	if _, err := cf.get(nil); err == nil {
		t.Fatal("missing files")
	}
}

// TestHTTPFetchExact: a key set of exactly MaxKeySet bytes is fetched.
func TestHTTPFetchExact(t *testing.T) {
	srv := tlsServer(t, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write(make([]byte, MaxKeySet))
	}))
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	b, err := HTTPFetch(context.Background(), &Issuer{JWKSURL: srv.URL, CAPEM: ca})
	if err != nil || len(b) != MaxKeySet {
		t.Fatal(err)
	}
}

// tlsServer starts a TLS test server whose handshake errors are not logged.
func tlsServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestMoreBoundaries(t *testing.T) {
	// A token of exactly MaxToken bytes (header and payload padding chosen to hit it).
	v := verifier(t)
	found := false
	for hp := 0; hp < 3 && !found; hp++ {
		for pp := 0; pp < 6000 && !found; pp++ {
			c := claims()
			c["pad"] = strings.Repeat("x", pp)
			cj, _ := json.Marshal(c)
			h := []byte(`{"alg":"RS256","kid":"r1"` + strings.Repeat(" ", hp) + `}`)
			if len(b64(h))+len(b64(cj))+2+len(b64(make([]byte, 256))) != MaxToken {
				continue
			}
			found = true
			raw := signRaw(h, cj, "RS256")
			if _, err := v.Verify(context.Background(), raw); err != nil {
				t.Fatalf("token of %d bytes: %v", len(raw), err)
			}
		}
	}
	if !found {
		t.Fatal("no padding reaches MaxToken")
	}
	// A claim the token lacks never matches, not even the pattern "*".
	p, err := ParsePolicy([]byte(policyJSON(func(m map[string]any) { claimsOf(m)["runner_environment"] = []string{"*"} })))
	ok(t, err)
	c := map[string]json.RawMessage{"repository": json.RawMessage(`"example/web"`), "ref": json.RawMessage(`"refs/heads/main"`)}
	if p.Roles["deploy"].Match(c) {
		t.Fatal("missing claim matched *")
	}
	c["runner_environment"] = json.RawMessage(`"x"`)
	if !p.Roles["deploy"].Match(c) {
		t.Fatal("* does not match")
	}
	// Fetched sets are cached per issuer, URL and CA: another URL fetches its own set.
	f := &fetcher{body: jwks2()}
	k := &KeySets{Fetch: f.fetch, Now: func() time.Time { return time.Unix(t0, 0) }}
	a := &Issuer{Name: "x", JWKSURL: "https://a.example.org/k"}
	b2 := &Issuer{Name: "x", JWKSURL: "https://b.example.org/k"}
	_, _ = k.Key(context.Background(), a, "f1")
	_, _ = k.Key(context.Background(), b2, "f1")
	if f.n != 2 {
		t.Fatal(f.n)
	}
	// openAudit returns the last line of a long log.
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	long := strings.Repeat(`{"prev":"x"}`+"\n", auditTail/10) + `{"last":1}` + "\n"
	ok(t, os.WriteFile(path, []byte(long), 0o600))
	fh, last, err := openAudit(path)
	ok(t, err)
	_ = fh.Close()
	if string(last) != `{"last":1}` {
		t.Fatalf("%q", last)
	}
}
