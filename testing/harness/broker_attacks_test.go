package harness_test

// symbolon-broker (spec/22-broker.md; attack matrix rows "Broker behind a malicious server" and "Forged and replayed
// CI tokens").

import (
	"context"
	stdcrypto "crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/broker"
	"github.com/WayneNani/symbolon/internal/machinehost"
	"github.com/WayneNani/symbolon/testing/harness"
)

const (
	brIssuer   = "https://token.actions.githubusercontent.com"
	brAudience = "https://broker.example.org"
)

// ciIssuer signs ID tokens like the CI platform.
type ciIssuer struct{ key *rsa.PrivateKey }

func newCIIssuer(t *testing.T) *ciIssuer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	noErr(t, err)
	return &ciIssuer{key: k}
}

func brB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (c *ciIssuer) jwks() map[string]any {
	return map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
		"n": brB64(c.key.N.Bytes()), "e": "AQAB"}}}
}

// token signs claims of the honest job (example/web on main) at now with changes.
func (c *ciIssuer) token(now int64, header map[string]any, mod func(map[string]any)) string {
	claims := map[string]any{"iss": brIssuer, "aud": brAudience, "repository": "example/web",
		"ref": "refs/heads/main", "iat": now, "exp": now + 300, "jti": now}
	if mod != nil {
		mod(claims)
	}
	if header == nil {
		header = map[string]any{"alg": "RS256", "kid": "k1"}
	}
	h, _ := json.Marshal(header)
	cl, _ := json.Marshal(claims)
	input := brB64(h) + "." + brB64(cl)
	sum := sha256.Sum256([]byte(input))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, c.key, stdcrypto.SHA256, sum[:])
	return input + "." + brB64(sig)
}

func (c *ciIssuer) policy() string {
	p, _ := json.Marshal(map[string]any{"v": 1, "audience": brAudience,
		"issuers": []any{map[string]any{"name": "github", "issuer": brIssuer, "jwks": c.jwks()}},
		"roles": []any{map[string]any{"name": "deploy", "issuer": "github",
			"claims":  map[string]any{"repository": []string{"example/web"}, "ref": []string{"refs/heads/main"}},
			"secrets": []any{map[string]any{"env": "API_KEY", "ref": "symbolon://prod/API_KEY"}}}}})
	return string(p)
}

// TestRule_BR_MaliciousServer: the broker issues only values its machine validated from the vault. The server
// rolls the vault back after the owner rotated the secret, or forges a blob → 502, nothing issued; an outage is
// bridged by the machine cache for values, but the policy ages out after policy_max_age → 503. The machine writes
// nothing; the server never sees a token.
func TestRule_BR_MaliciousServer(t *testing.T) {
	n := newNet(t)
	owner := n.create("owner")
	vault := secretsVault(t, owner)
	ci := newCIIssuer(t)
	policyItem, secretItem := logs.NewID(), logs.NewID()
	writeSecret(t, owner, vault, policyItem, "policy", ci.policy())
	writeSecret(t, owner, vault, secretItem, "API_KEY", "v1")
	m := enrolMachine(t, n, owner, vault)
	calls := len(n.srv.Calls())
	tr := n.srv.Client("machine", m.Identity().ID())
	now := func() time.Time { return time.Unix(int64(n.clock), 0) }
	ref, err := machine.ParseRef("symbolon://prod/policy")
	noErr(t, err)
	b := &broker.Broker{Source: machinehost.NewMachineSource(m, func(context.Context) (sync.Transport, error) {
		return tr, nil
	}, 0, now), PolicyRef: ref, Keys: &broker.KeySets{Now: now}, Now: now, Start: now().Add(-time.Hour),
		Replay: &broker.ReplayCache{}, Rates: &broker.RoleRates{}}
	noErr(t, b.RefreshPolicy(n.ctx))
	ask := func() (string, error) {
		r, err := b.Exchange(n.ctx, ci.token(int64(n.clock), nil, nil), broker.Request{Role: "deploy"},
			&broker.Record{})
		n.clock++ // the next token is another one (a refused exchange used this one up)
		if err != nil {
			return "", err
		}
		return r.Secrets[0].Value, nil
	}
	if v, err := ask(); err != nil || v != "v1" {
		t.Fatalf("live: %q %v", v, err)
	}
	writeSecret(t, owner, vault, secretItem, "API_KEY", "v2")
	if v, err := ask(); err != nil || v != "v2" {
		t.Fatalf("rotated: %q %v", v, err)
	}

	// MS-4: the vault as it was before the rotation.
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"machine"}}, n.back, 3))
	if v, err := ask(); !errors.Is(err, broker.ErrUpstream) || v != "" {
		t.Fatalf("rollback: %q %v", v, err)
	}
	n.srv.Reset()

	// A forged blob of a new revision.
	writeSecret(t, owner, vault, secretItem, "API_KEY", "v3")
	n.srv.Add(harness.Mutation{Name: "forge", Sel: harness.Sel{Clients: []string{"machine"}, Op: harness.OpGetBlobs},
		Edit: func(_ harness.Call, p *harness.Payload) {
			for i := range p.Blobs {
				bb := append([]byte(nil), p.Blobs[i].Bytes...)
				bb[len(bb)/2] ^= 1
				p.Blobs[i].Bytes = bb
			}
		}})
	if v, err := ask(); !errors.Is(err, broker.ErrUpstream) || v != "" {
		t.Fatalf("forged blob: %q %v", v, err)
	}
	if err := b.RefreshPolicy(n.ctx); err == nil {
		t.Fatal("a forged policy blob was accepted")
	}
	n.srv.Reset()
	noErr(t, b.RefreshPolicy(n.ctx))
	if v, err := ask(); err != nil || v != "v3" {
		t.Fatalf("honest again: %q %v", v, err)
	}

	// Outage: values come from the cache, but the policy is not renewed and ages out (BR-6).
	n.srv.Add(harness.Mutation{Name: "outage", Sel: harness.Sel{Clients: []string{"machine"}},
		Route: func(harness.Call, logs.ID) sync.Transport { return unreachable{} }})
	noErr(t, b.RefreshPolicy(n.ctx)) // from the cache: valid, but not live
	if v, err := ask(); err != nil || v != "v3" {
		t.Fatalf("outage within the policy age: %q %v", v, err)
	}
	n.clock += uint64(broker.DefaultPolicyMaxAge / time.Second)
	if _, err := ask(); !errors.Is(err, broker.ErrUnavailable) {
		t.Fatalf("outage after the policy age: %v", err)
	}
	n.srv.Reset()
	if w := n.writesBy("machine", calls); len(w) != 0 {
		t.Fatalf("machine wrote to the server: %v", w)
	}
}

// TestRule_BR_ForgedTokens: tokens that the platform did not sign for the broker and the honest job (22 §4, B1–B5)
// get nothing: alg none, HS256 with the issuer's public key, a key in the header, another audience, another
// repository or branch, an expired token, a replayed token.
func TestRule_BR_ForgedTokens(t *testing.T) {
	ci := newCIIssuer(t)
	p, err := broker.ParsePolicy([]byte(ci.policy()))
	noErr(t, err)
	at := int64(2_000_000_000)
	now := func() time.Time { return time.Unix(at, 0) }
	v := &broker.Verifier{Audience: p.Audience, Issuers: p.Issuers, Keys: &broker.KeySets{Now: now}, Now: now,
		Start: time.Unix(at-3600, 0)}
	hs := func() string {
		h, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "k1"})
		c, _ := json.Marshal(map[string]any{"iss": brIssuer, "aud": brAudience, "repository": "example/web",
			"ref": "refs/heads/main", "iat": at, "exp": at + 300})
		in := brB64(h) + "." + brB64(c)
		m := hmac.New(sha256.New, ci.key.N.Bytes())
		m.Write([]byte(in))
		return in + "." + brB64(m.Sum(nil))
	}()
	for name, raw := range map[string]string{
		"alg none":         ci.token(at, map[string]any{"alg": "none", "kid": "k1"}, nil),
		"HS256":            hs,
		"jwk header":       ci.token(at, map[string]any{"alg": "RS256", "kid": "k1", "jwk": ci.jwks()}, nil),
		"other audience":   ci.token(at, nil, func(c map[string]any) { c["aud"] = "https://other.example.org" }),
		"expired":          ci.token(at-400, nil, nil),
		"before the fence": ci.token(at-3600, nil, func(c map[string]any) { c["exp"] = at + 60 }),
	} {
		if _, err := v.Verify(context.Background(), raw); !errors.Is(err, broker.ErrToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	tok, err := v.Verify(context.Background(), ci.token(at, nil, func(c map[string]any) { c["repository"] = "evil/web" }))
	noErr(t, err)
	if p.Roles["deploy"].Match(tok.Claims) {
		t.Fatal("another repository matched")
	}
	tok, err = v.Verify(context.Background(), ci.token(at, nil, func(c map[string]any) { c["ref"] = "refs/heads/x" }))
	noErr(t, err)
	if p.Roles["deploy"].Match(tok.Claims) {
		t.Fatal("another branch matched")
	}
	honest, err := v.Verify(context.Background(), ci.token(at, nil, nil))
	noErr(t, err)
	if !p.Roles["deploy"].Match(honest.Claims) {
		t.Fatal("the honest job does not match")
	}
	c := &broker.ReplayCache{}
	noErr(t, c.Insert(honest.Replay, honest.Exp, now()))
	if err := c.Insert(honest.Replay, honest.Exp, now()); !errors.Is(err, broker.ErrToken) {
		t.Fatalf("replay: %v", err)
	}
}

// TestRule_BR_PublishedSigningKey: a key set that carries the private members of its signing key (the platform
// published the key, so anyone can sign tokens with it) is refused as a whole (BR-20, BR-21; found by the differential
// test tools/josediff): a pinned set fails the policy, a fetched set is never used, and a token signed with the
// published key gets nothing.
func TestRule_BR_PublishedSigningKey(t *testing.T) {
	ci := newCIIssuer(t)
	leaked := ci.jwks()
	k := leaked["keys"].([]any)[0].(map[string]any)
	k["d"] = brB64(ci.key.D.Bytes())
	p, err := broker.ParsePolicy([]byte(ci.policy()))
	noErr(t, err)
	set, _ := json.Marshal(leaked)
	if _, err := broker.ParseKeySet(set); !errors.Is(err, broker.ErrKeySet) {
		t.Fatalf("set with d: %v", err)
	}
	if _, err := broker.ParsePolicy([]byte(leakedPolicy(t, ci, leaked))); err == nil {
		t.Fatal("a policy with a published private key was accepted")
	}
	at := int64(2_000_000_000)
	now := func() time.Time { return time.Unix(at, 0) }
	for _, iss := range p.Issuers {
		iss.Pinned, iss.JWKSURL = nil, "https://token.actions.githubusercontent.com/.well-known/jwks"
	}
	v := &broker.Verifier{Audience: p.Audience, Issuers: p.Issuers, Now: now, Start: time.Unix(at-3600, 0),
		Keys: &broker.KeySets{Now: now, Fetch: func(context.Context, *broker.Issuer) ([]byte, error) { return set, nil }}}
	if _, err := v.Verify(context.Background(), ci.token(at, nil, nil)); !errors.Is(err, broker.ErrUnavailable) {
		t.Fatalf("token of a fetched set with d: %v", err)
	}
}

// leakedPolicy returns the policy of ci with the key set jwks pinned.
func leakedPolicy(t *testing.T, ci *ciIssuer, jwks map[string]any) string {
	t.Helper()
	var p map[string]any
	noErr(t, json.Unmarshal([]byte(ci.policy()), &p))
	p["issuers"].([]any)[0].(map[string]any)["jwks"] = jwks
	b, err := json.Marshal(p)
	noErr(t, err)
	return string(b)
}
