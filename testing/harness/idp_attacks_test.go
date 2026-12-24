package harness_test

import (
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/idpflow/idptest"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// The IdP rows of the attack matrix (spec/24, AP 4.4). The server is the honest memserver with the gate; the IdP is
// a key of this file, configured as the operator would (IP-13).

const idpIssuer = "https://idp.example.org/realms/team"

var idpPolicy = logs.IdPPolicy{Issuer: idpIssuer, ClientID: "symbolon", MaxAge: 3600, Group: "team"}

// idpWorld is a family org whose policy requires the IdP, with an org vault v of alice granted to bob for reading.
type idpWorld struct {
	*family
	bob *device
	v   logs.ID
	key *ecdsa.PrivateKey
}

func newIdPWorld(t *testing.T) *idpWorld {
	t.Helper()
	f := newFamily(t)
	w := &idpWorld{family: f, bob: f.join(t, "bob", f.alice, f.alice)}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	noErr(t, err)
	w.key = key
	keys, err := oidc.ParseKeySet(w.jwks())
	noErr(t, err)
	f.n.back.SetIdPIssuers(map[string]*oidc.KeySet{idpIssuer: keys})
	v, err := f.alice.e.CreateVault(f.n.ctx, f.alice.d, logs.VaultShared, &f.org.Org)
	noErr(t, err)
	w.v = v
	noErr(t, f.alice.e.Grant(f.n.ctx, f.alice.d, v, []sync.Share{{Account: acctOf(w.bob), Role: logs.RoleRead}}))
	_, err = w.bob.e.LoadVaultKeys(f.n.ctx, w.bob.d, v)
	noErr(t, err)
	p := logs.DefaultPolicy()
	p.IdP = &idpPolicy
	noErr(t, qerr(f.alice.e.SetPolicy(f.n.ctx, f.alice.d, f.org.Org, p)))
	alice := w.session(f.alice)
	noErr(t, alice.LinkVaultOrg(f.n.ctx, v, f.org.Org))
	noErr(t, alice.SetOrgIdP(f.n.ctx, f.org.Org, idpPolicy, 1))
	return w
}

// session is a direct session of the device's account at the honest backend (the harness's own transport has no
// IdP calls; logins of an account's sessions are shared at the memserver, idp.go).
func (w *idpWorld) session(x *device) *memserver.Session { return w.n.back.Session(acctOf(x)) }

func (w *idpWorld) jwks() []byte {
	pub, err := w.key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1",
		"x": b64u(pub[1:33]), "y": b64u(pub[33:])}}})
	return b
}

// claims returns valid claims for a session (nonce of its key), with changes (nil deletes).
func (w *idpWorld) claims(s *memserver.Session, change map[string]any) map[string]any {
	c := map[string]any{"iss": idpIssuer, "aud": "symbolon", "sub": "user-1", "iat": w.n.clock - 5,
		"exp": w.n.clock + 300, "nonce": oidc.Nonce(s.SessionPublicKey()), "groups": []string{"team"}}
	for k, v := range change {
		if v == nil {
			delete(c, k)
			continue
		}
		c[k] = v
	}
	return c
}

// mint signs claims with the header's alg: ES256 with the IdP key, HS256 keyed with the published key (the key
// confusion attack), none without a signature.
func (w *idpWorld) mint(header, claims map[string]any) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64u(h) + "." + b64u(c)
	d := sha256.Sum256([]byte(input))
	switch header["alg"] {
	case "ES256":
		r, s, err := ecdsa.Sign(rand.Reader, w.key, d[:])
		if err != nil {
			panic(err)
		}
		return input + "." + b64u(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
	case "HS256":
		m := hmac.New(stdcrypto.SHA256.New, w.jwks())
		m.Write([]byte(input))
		return input + "." + b64u(m.Sum(nil))
	}
	return input + "."
}

func (w *idpWorld) token(s *memserver.Session, change map[string]any) string {
	return w.mint(map[string]any{"alg": "ES256", "kid": "k1"}, w.claims(s, change))
}

// login presents a valid token for x and records it in x's client state.
func (w *idpWorld) login(t *testing.T, x *device, sub string) {
	t.Helper()
	s := w.session(x)
	_, err := s.PresentIdPAssertion(w.n.ctx, w.org.Org, w.token(s, map[string]any{"sub": sub}))
	noErr(t, err)
	_, err = x.e.RecordIdPLogin(w.n.ctx, w.org.Org, idpIssuer, "symbolon", oidc.Subject(idpIssuer, sub))
	noErr(t, err)
}

// TestRule_IP_StaleLogin (24 IP-11, IP-14, IP-17, IP-19): without a login, after max_age, and on a fresh device of
// the member, the honest server and the honest client refuse the org vault; a login opens it.
func TestRule_IP_StaleLogin(t *testing.T) {
	w := newIdPWorld(t)
	n, bob := w.n, w.bob
	_, err := bob.e.LoadVaultKeys(n.ctx, bob.d, w.v)
	wantAny(t, "no login", err, sync.ErrIdPLogin)
	w.login(t, bob, "bob")
	_, err = bob.e.LoadVaultKeys(n.ctx, bob.d, w.v)
	noErr(t, err)

	// The server's gate alone: a client state with a login, a server whose login ran out.
	n.back.ExpireIdPLogins(w.org.Org)
	_, err = bob.e.LoadVaultKeys(n.ctx, bob.d, w.v)
	wantAny(t, "server login expired", err, sync.ErrIdPLogin)
	// The client's check alone: a server that ignores the gate (no mirror), a client whose login ran out.
	w.login(t, bob, "bob")
	n.back.ClearIdPMirror(w.org.Org)
	n.clock += idpPolicy.MaxAge
	_, err = bob.e.LoadVaultKeys(n.ctx, bob.d, w.v)
	wantAny(t, "client login expired", err, sync.ErrIdPLogin)
	// Another device of bob (paired later; a device kept after the member was disabled at the IdP) has no login.
	stolen := bob.pair("bob-2")
	_, err = stolen.e.LoadVaultKeys(n.ctx, stolen.d, w.v)
	wantAny(t, "fresh device", err, sync.ErrIdPLogin)
}

// TestRule_IP_ForgedAssertion (24 IP-9, IP-10, IP-12): forged, misdirected, stale and replayed tokens are refused
// and record nothing; another subject than the bound one is refused.
func TestRule_IP_ForgedAssertion(t *testing.T) {
	w := newIdPWorld(t)
	n, bob := w.n, w.bob
	s := w.session(bob)
	other := w.session(w.alice)
	es := map[string]any{"alg": "ES256", "kid": "k1"}
	for name, tok := range map[string]string{
		"other issuer":          w.token(s, map[string]any{"iss": "https://evil.example.org"}),
		"other audience":        w.token(s, map[string]any{"aud": "other-client"}),
		"azp of another client": w.token(s, map[string]any{"azp": "other-client"}),
		"alg none":              w.mint(map[string]any{"alg": "none", "kid": "k1"}, w.claims(s, nil)),
		"HS256 with the key":    w.mint(map[string]any{"alg": "HS256", "kid": "k1"}, w.claims(s, nil)),
		"unknown kid":           w.mint(map[string]any{"alg": "ES256", "kid": "k9"}, w.claims(s, nil)),
		"expired":               w.token(s, map[string]any{"exp": n.clock - 120, "iat": n.clock - 400}),
		"issued 20 minutes ago": w.token(s, map[string]any{"iat": n.clock - 1200}),
		"missing group":         w.token(s, map[string]any{"groups": []string{"staff"}}),
		"nonce of another key":  w.mint(es, w.claims(other, nil)),
	} {
		if _, err := s.PresentIdPAssertion(n.ctx, w.org.Org, tok); !errors.Is(err, sync.ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if v, err := s.GetOrgIdP(n.ctx, w.org.Org); err != nil || v.ValidUntil != 0 {
		t.Fatalf("a refused token recorded a login: %+v %v", v, err)
	}
	_, err := bob.e.LoadVaultKeys(n.ctx, bob.d, w.v)
	wantAny(t, "vault after forged tokens", err, sync.ErrIdPLogin)
	w.login(t, bob, "bob")
	if _, err := s.PresentIdPAssertion(n.ctx, w.org.Org, w.token(s, map[string]any{"sub": "mallory"})); !errors.Is(err, sync.ErrForbidden) {
		t.Fatal("another subject accepted:", err)
	}
}

// TestRule_IP_PolicyDowngrade (24 IP-4a, IP-15, 13 QR-8): the server or one admin cannot drop idp without the
// quorum, a server without mirror leaves the client check in place, and a session without a login cannot clear the
// honest server's mirror.
func TestRule_IP_PolicyDowngrade(t *testing.T) {
	tm := newTeamOrg(t)
	n, alice, org := tm.n, tm.alice, tm.org.Org
	before := syncedOrg(t, tm.carol, org)
	earlier, _ := before.Entry(before.Len() - 1)
	p := logs.DefaultPolicy()
	p.IdP = &idpPolicy
	q, err := alice.e.SetPolicy(n.ctx, alice.d, org, p)
	noErr(t, err)
	noErr(t, qerr(tm.bob.e.Approve(n.ctx, tm.bob.d, org, q.Proposal)))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	noErr(t, err)
	w := &idpWorld{family: tm.family, key: key}
	keys, err := oidc.ParseKeySet(w.jwks())
	noErr(t, err)
	n.back.SetIdPIssuers(map[string]*oidc.KeySet{idpIssuer: keys})
	noErr(t, w.session(alice).SetOrgIdP(n.ctx, org, idpPolicy, 9))
	w.login(t, alice, "alice")
	// The honest server never takes the mirror back to an older policy position (IP-15, migration 00026).
	older := idpPolicy
	older.Group = ""
	if err := w.session(alice).SetOrgIdP(n.ctx, org, older, 8); !errors.Is(err, sync.ErrSequence) {
		t.Fatalf("older position: %v", err)
	}
	v, err := alice.e.CreateVault(n.ctx, alice.d, logs.VaultShared, &org)
	noErr(t, err)
	noErr(t, alice.e.Grant(n.ctx, alice.d, v, []sync.Share{{Account: acctOf(tm.carol), Role: logs.RoleRead}}))
	noErr(t, w.session(alice).LinkVaultOrg(n.ctx, v, org))

	o := syncedOrg(t, tm.carol, org)
	last, _ := o.Entry(o.Len() - 1)
	h := last.Hash()
	plain, err := logs.NewEntry(logs.Draft{Log: o.ID(), Seq: o.Len(), Prev: &h, Type: logs.TypeSetPolicy,
		Body: logs.DefaultPolicy().Body(), Signers: []logs.Signer{signer(tm.bob)}})
	noErr(t, err)
	for _, c := range []struct {
		name string
		obj  []byte
		err  error
	}{
		{"plain entry without idp", plain.Sign(tm.bob.d.Identity()).Encode(), logs.ErrMalformed},
		{"one signature", quorumEntry(t, o, logs.TypeSetPolicy, logs.DefaultPolicy().Body(), tm.bob).Encode(),
			logs.ErrUnauthorised},
		{"replayed policy before idp", earlier.Encode(), logs.ErrChain},
	} {
		serveOrg(n, "carol", org, c.obj)
		_, err := tm.carol.e.SyncOrg(n.ctx, org)
		wantAny(t, c.name, err, c.err)
	}
	n.srv.Reset()
	if pol, err := tm.carol.e.SyncOrg(n.ctx, org); err != nil || pol.Policy().IdP == nil {
		t.Fatalf("policy weakened: %v", err)
	}
	// The server drops its mirror and serves the vault without a login: the client still refuses.
	n.back.ClearIdPMirror(org)
	_, err = tm.carol.e.LoadVaultKeys(n.ctx, tm.carol.d, v)
	wantAny(t, "server without mirror", err, sync.ErrIdPLogin)
	// A stolen admin session without a login cannot clear the honest server's mirror.
	noErr(t, w.session(alice).SetOrgIdP(n.ctx, org, idpPolicy, 9))
	err = w.session(tm.bob).ClearOrgIdP(n.ctx, org)
	wantAny(t, "clear without login", err, sync.ErrIdPLogin)
	if _, ok := n.back.IdPMirror(org); !ok {
		t.Fatal("mirror cleared without a login")
	}
}

// TestRule_IP_GatedOrgRole (24 IP-14, 15 AR-8; migration 00027): a member whose login ran out has no role in the org
// also where the server asks whether two accounts share it: it files no access request for the org's linked vault,
// neither lists nor withdraws the one it filed while logged in, and adds no co-member of the org to a vault of its
// own; after a login all of it works again.
func TestRule_IP_GatedOrgRole(t *testing.T) {
	w := newIdPWorld(t)
	n, alice := w.n, w.alice
	w.login(t, alice, "alice") // admitting carol is an org-log append, which the gate refuses without a login
	carol := w.join(t, "carol", alice, alice)
	requests := carol.ac()

	err := requests.PutAccessRequest(n.ctx, w.v, logs.NewID(), []byte("request"), n.clock+3600)
	wantAny(t, "gated member files a request", err, sync.ErrForbidden)
	w.login(t, carol, "carol")
	r := logs.NewID()
	noErr(t, requests.PutAccessRequest(n.ctx, w.v, r, []byte("request"), n.clock+3600))
	own, err := requests.ListOwnAccessRequests(n.ctx)
	if err != nil || len(own) != 1 || own[0].ID != r {
		t.Fatalf("own requests after the login: %v %v", own, err)
	}

	n.back.ExpireIdPLogins(w.org.Org)
	own, err = requests.ListOwnAccessRequests(n.ctx)
	if err != nil || len(own) != 0 {
		t.Fatalf("gated requester lists %v %v", own, err)
	}
	wantAny(t, "gated requester withdraws", requests.DeleteAccessRequest(n.ctx, w.v, r), sync.ErrForbidden)
	if len(n.back.AccessRequests()) != 1 {
		t.Fatal("the gated requester's withdrawal went through")
	}

	// alice's own vault outside the org: she adds no account she shares only the gated org with.
	u, err := alice.e.CreateVault(n.ctx, alice.d, logs.VaultShared, nil)
	noErr(t, err)
	err = w.session(alice).SetVaultMember(n.ctx, u, acctOf(carol), memserver.RoleRead, 0)
	wantAny(t, "gated admin adds a co-member of the org", err, sync.ErrForbidden)
	w.login(t, alice, "alice")
	noErr(t, w.session(alice).SetVaultMember(n.ctx, u, acctOf(carol), memserver.RoleRead, 0))
}

// TestRule_IP_ForgedRedirect (24 IP-8b; a local app and the redirect host, not the Symbolon server): another app sends
// the Android app a callback of its own (another or no state, an error without the state, another host or path, a
// fragment, repeated parameters) → refused, the login keeps waiting; the genuine callback completes it. A code that
// reached the redirect host instead of the app (an unverified app link) is useless without the PKCE verifier.
func TestRule_IP_ForgedRedirect(t *testing.T) {
	p := idptest.New()
	t.Cleanup(p.Close)
	ctx := context.Background()
	const redirect = "https://symbolon.example.org/idp-callback"
	c := idpflow.Config{HTTP: p.Client()}
	f, err := c.Begin(ctx, idpflow.Request{Issuer: p.Issuer(), ClientID: "symbolon", SessionKey: make([]byte, 32)},
		redirect)
	noErr(t, err)
	back, err := p.Authorize(ctx, f.URL)
	noErr(t, err)
	u, err := url.Parse(back)
	noErr(t, err)
	q := u.Query()
	for _, cb := range []string{
		redirect + "?code=attacker&state=guess",
		redirect + "?code=attacker",
		redirect + "?error=access_denied",
		"https://evil.example.org/idp-callback?" + u.RawQuery,
		redirect + "/x?" + u.RawQuery,
		back + "#frag",
		back + "&state=" + url.QueryEscape(q.Get("state")),
		back + "&code=attacker",
	} {
		if _, err := f.Code(cb); !errors.Is(err, idpflow.ErrState) {
			t.Fatalf("%q: %v", cb, err)
		}
	}
	// The code at the redirect host: exchanged with another verifier, the IdP refuses it.
	form := oidc.TokenForm("symbolon", q.Get("code"), redirect, oidc.Encode(make([]byte, 32)))
	res, err := p.Client().PostForm(p.Issuer()+"/token", form)
	noErr(t, err)
	_ = res.Body.Close()
	if res.StatusCode == http.StatusOK {
		t.Fatal("code redeemed without the verifier")
	}
	// The genuine callback: its code was spent by the attempt above at this fake IdP (single use), so a fresh login.
	f, err = c.Begin(ctx, idpflow.Request{Issuer: p.Issuer(), ClientID: "symbolon", SessionKey: make([]byte, 32)},
		redirect)
	noErr(t, err)
	back, err = p.Authorize(ctx, f.URL)
	noErr(t, err)
	code, err := f.Code(back)
	noErr(t, err)
	r, err := f.Finish(ctx, code)
	noErr(t, err)
	if r.Claims.Subject != "user-1" {
		t.Fatal(r.Claims.Subject)
	}
}
