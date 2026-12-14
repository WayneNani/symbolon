package broker

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const (
	origin   = "https://vault.example.org"
	ghIssuer = "https://token.actions.githubusercontent.com"
	fjIssuer = "https://forgejo.example.org/api/actions"
	audience = "https://broker.example.org"
	t0       = int64(2_000_000_000)
)

var (
	devKEK   = bytes.Repeat([]byte{0x42}, 32)
	platform = crypto.Secret(bytes.Repeat([]byte{0x24}, 32))
)

// keys of the fake issuers, generated once.
var (
	keysOnce gosync.Once
	rsaKey   *rsa.PrivateKey
	rsaKey2  *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
)

func testKeys() {
	keysOnce.Do(func() {
		rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
		rsaKey2, _ = rsa.GenerateKey(rand.Reader, 2048)
		ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaJWKJSON(kid string, k *rsa.PrivateKey) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64(k.N.Bytes()),
		"e": "AQAB", "x5t": "abc"}
}

func ecJWKJSON(kid string, k *ecdsa.PrivateKey) map[string]any {
	return map[string]any{"kty": "EC", "kid": kid, "crv": "P-256", "x": b64(k.X.FillBytes(make([]byte, 32))),
		"y": b64(k.Y.FillBytes(make([]byte, 32)))}
}

// jwks returns the JWK set JSON of the GitHub fake: kid "r1" (RSA) and "e1" (EC).
func jwks() []byte {
	testKeys()
	b, _ := json.Marshal(map[string]any{"keys": []any{rsaJWKJSON("r1", rsaKey), ecJWKJSON("e1", ecKey)}})
	return b
}

// jwks2 is the set of the Forgejo fake: kid "f1" (another RSA key).
func jwks2() []byte {
	testKeys()
	b, _ := json.Marshal(map[string]any{"keys": []any{rsaJWKJSON("f1", rsaKey2)}})
	return b
}

// claims returns the claims of an honest GitHub job of example/web on main for the broker.
func claims() map[string]any {
	return map[string]any{"iss": ghIssuer, "aud": audience, "sub": "repo:example/web:ref:refs/heads/main",
		"repository": "example/web", "repository_id": "4711", "repository_owner": "example", "ref": "refs/heads/main",
		"environment": "production", "workflow_ref": "example/web/.github/workflows/deploy.yml@refs/heads/main",
		"event_name": "push", "run_id": "99", "run_attempt": "1", "actor": "alice", "sha": "abc",
		"iat": t0, "nbf": t0, "exp": t0 + 300, "jti": "j1"}
}

// sign builds a compact JWS from a header and claims with the signer of alg ("RS256": rsaKey, "RS256-2":
// rsaKey2, "ES256": ecKey, anything else: an empty signature).
func sign(header, claims map[string]any, alg string) string {
	testKeys()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	return signRaw(h, c, alg)
}

func signRaw(h, c []byte, alg string) string {
	input := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	switch alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, rsaKey, stdcrypto.SHA256, sum[:])
	case "RS256-2":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, rsaKey2, stdcrypto.SHA256, sum[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, ecKey, sum[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	return input + "." + b64(sig)
}

// token is a valid RS256 token of the honest job with changes.
func token(mod func(h, c map[string]any)) string {
	h := map[string]any{"alg": "RS256", "kid": "r1", "typ": "JWT"}
	c := claims()
	if mod != nil {
		mod(h, c)
	}
	alg, _ := h["alg"].(string)
	return sign(h, c, alg)
}

// policyJSON is the test policy: GitHub (pinned keys) and Forgejo (fetched), a Postgres target, an SSH CA and roles.
func policyJSON(mod func(p map[string]any)) string {
	var gh any
	_ = json.Unmarshal(jwks(), &gh)
	p := map[string]any{"v": 1, "audience": audience,
		"issuers": []any{
			map[string]any{"name": "github", "issuer": ghIssuer, "jwks": gh, "algorithms": []string{"RS256", "ES256"}},
			map[string]any{"name": "forgejo", "issuer": fjIssuer, "jwks_url": "https://forgejo.example.org/api/actions/.well-known/keys"},
		},
		"postgres": []any{map[string]any{"name": "app", "host": "127.0.0.1", "database": "app", "tls": "disable",
			"admin": "symbolon://broker/pg-admin", "max_roles": 3}},
		"ssh_cas": []any{map[string]any{"name": "prod", "key": "symbolon://broker/ssh-ca"}},
		"roles": []any{
			map[string]any{"name": "deploy", "issuer": "github",
				"claims":   map[string]any{"repository": []string{"example/web"}, "ref": []string{"refs/heads/main"}},
				"secrets":  []any{map[string]any{"env": "API_KEY", "ref": "symbolon://broker/API_KEY"}},
				"postgres": map[string]any{"target": "app", "roles": []string{"app_rw"}, "ttl": "15m"},
				"ssh": map[string]any{"ca": "prod", "principals": []string{"deploy"}, "ttl": "10m",
					"source_addresses": []string{"192.0.2.0/24"}, "force_command": "/usr/bin/deploy",
					"extensions": []string{"permit-pty"}}},
			map[string]any{"name": "secrets-only", "issuer": "github", "max_per_hour": 2,
				"claims":  map[string]any{"repository": []string{"example/*"}, "environment": []string{"production"}},
				"secrets": []any{map[string]any{"env": "API_KEY", "ref": "symbolon://broker/API_KEY"}}},
			map[string]any{"name": "forgejo-build", "issuer": "forgejo",
				"claims":  map[string]any{"repository": []string{"example/web"}, "ref": []string{"refs/heads/*"}},
				"secrets": []any{map[string]any{"env": "API_KEY", "ref": "symbolon://broker/API_KEY"}}},
		}}
	if mod != nil {
		mod(p)
	}
	b, _ := json.Marshal(p)
	return string(b)
}

// world is one honest server, a clock, an admin account with the broker vault (local name "broker") and the
// broker's machine.
type world struct {
	t     testing.TB
	ctx   context.Context
	clock atomic.Int64
	srv   *memserver.Server
	admin *account.Device
	e     *sync.Engine
	vault logs.ID
	m     *machine.Machine
	ids   map[string]logs.ID
	tr    func() (sync.Transport, error) // nil: the honest session
}

func newWorld(t testing.TB) *world {
	t.Helper()
	return newWorldAt(t, "")
}

// newWorldAt builds the world with the machine in the CLI data directory home (platform-secret and machine/), or in
// memory for "".
func newWorldAt(t testing.TB, home string) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), ids: map[string]logs.ID{}}
	w.clock.Store(t0)
	w.srv = memserver.New(func() uint64 { return uint64(w.clock.Load()) })
	d, out, err := account.Create(account.Options{Platform: devKEK, Storage: logs.StorageSoftware, Name: "admin"})
	ok(t, err)
	w.admin = d
	w.e, err = sync.Open(sync.Config{Transport: w.srv.Session(d.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x17}, 32), Account: d, Holder: d.Authority(), Server: origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.unix})
	ok(t, err)
	ok(t, w.e.Publish(w.ctx, out))
	_, err = w.e.LoadKeyring(w.ctx, d)
	ok(t, err)
	w.vault = w.secretsVault()
	l := d.Log()
	store := sync.Store(sync.NewMemStore())
	if home != "" {
		ok(t, os.MkdirAll(filepath.Join(home, dirMachine), 0o700))
		ok(t, os.WriteFile(filepath.Join(home, filePlatform), platform, 0o600))
		store = sync.FileStore{Dir: filepath.Join(home, dirMachine)}
	}
	w.m, err = machine.Init(w.ctx, machine.InitParams{Store: store, Platform: platform, Server: origin,
		Account: l.Account(), Trust: crypto.Fingerprint(l.GenesisKid()), Now: w.unix,
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			w.srv.RegisterMachine(id.ID(), l.Account())
			return w.srv.Session(id.ID()), nil
		}})
	ok(t, err)
	w.approve("broker")
	return w
}

func (w *world) unix() uint64   { return uint64(w.clock.Load()) }
func (w *world) now() time.Time { return time.Unix(w.clock.Load(), 0) }

func (w *world) secretsVault() logs.ID {
	w.t.Helper()
	v, tk := logs.NewID(), crypto.Secret(bytes.Repeat([]byte{0x33}, 32))
	l := w.admin.Log()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: v}, Type: logs.TypeGenesis,
		Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}},
		Body: logs.VaultGenesisBody{Vault: v, Owner: logs.Owner{Account: &logs.AccountRef{Account: l.Account(),
			Genesis: l.GenesisKid()}}, Kind: logs.VaultSecrets, TKCommit: logs.TKCommit(v, 0, tk)}})
	ok(w.t, err)
	ok(w.t, w.e.AppendVault(w.ctx, v, []*logs.Entry{g.Sign(w.admin.Identity())}))
	ok(w.t, w.e.AddTK(v, 0, tk))
	return v
}

func (w *world) approve(name string) {
	w.t.Helper()
	req, err := w.m.Request("broker-01")
	ok(w.t, err)
	ok(w.t, w.e.SyncVaultLog(w.ctx, w.vault))
	vl := w.e.VaultLog(w.vault)
	tk, err := w.e.Keys().TK(items.ID(w.vault), 0)
	ok(w.t, err)
	l := w.admin.Log()
	entry, g, err := machine.Approve(machine.ApproveParams{Vault: vl, Name: name, Identity: w.admin.Identity(),
		Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req, Typed: w.m.Identity().Fingerprint(),
		TKs: []crypto.Secret{tk}, Now: uint64(w.clock.Load())})
	ok(w.t, err)
	ok(w.t, w.e.AppendVault(w.ctx, w.vault, []*logs.Entry{entry}))
	w.srv.SetRole(w.vault, w.m.Identity().ID(), memserver.RoleRead)
	ok(w.t, w.m.Accept(g))
}

// put writes an item revision under a stable id per title.
func (w *world) put(p *items.Plain) {
	w.t.Helper()
	w.putAs(p.Title, p)
}

// del deletes the item of a title (a tombstone revision).
func (w *world) del(title string) {
	w.t.Helper()
	w.putAs(title, &items.Plain{Type: items.TypeTombstone})
}

func (w *world) putAs(title string, p *items.Plain) {
	w.t.Helper()
	id, known := w.ids[title]
	if !known {
		id = logs.NewID()
		w.ids[title] = id
	}
	_, err := w.e.SyncVault(w.ctx, w.vault)
	ok(w.t, err)
	pos, epoch := w.e.Position(w.vault)
	tk, err := w.e.Keys().TK(items.ID(w.vault), epoch)
	ok(w.t, err)
	s, err := items.Seal(w.e.VaultState(w.vault).NextRevisionKey(items.ID(id)), tk, w.admin.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: w.e.Author()}, p)
	ok(w.t, err)
	st, err := w.e.NextHead(w.vault, w.admin.Identity(), []*items.Sealed{s})
	ok(w.t, err)
	_, err = w.e.WriteHead(w.ctx, w.vault, st, []*items.Sealed{s})
	ok(w.t, err)
}

func apiKey(name, value string) *items.Plain {
	return &items.Plain{Type: items.TypeAPIKey, Title: name, Fields: []items.Field{{Kind: items.KindAPIKey, Value: value}}}
}

// caKey is the CA key of the tests (Ed25519), generated once.
var (
	caOnce gosync.Once
	caPEM  string
)

func testCA() string {
	caOnce.Do(func() {
		k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
		caPEM = k.MarshalOpenSSH("ca", nil)
	})
	return caPEM
}

// rsaCA returns an RSA CA key of the given size in PKCS#1 PEM.
func rsaCA(bits int) string {
	k, _ := rsa.GenerateKey(rand.Reader, bits)
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

func sshKeyItem(title, key, passphrase string) *items.Plain {
	f := []items.Field{{Kind: items.KindSSHPrivateKey, Value: key}}
	if passphrase != "" {
		f = append(f, items.Field{Kind: items.KindPassphrase, Value: passphrase})
	}
	return &items.Plain{Type: items.TypeSSHKey, Title: title, Fields: f}
}

func loginItem(title, user, pw string) *items.Plain {
	return &items.Plain{Type: items.TypeLogin, Title: title, Fields: []items.Field{
		{Kind: items.KindUsername, Value: user}, {Kind: items.KindPassword, Value: pw}}}
}

// seed writes the policy and the items it names.
func (w *world) seed(policy string) {
	w.put(apiKey("policy", policy))
	w.put(apiKey("API_KEY", "k-123"))
	w.put(sshKeyItem("ssh-ca", testCA(), ""))
	w.put(loginItem("pg-admin", "broker_admin", "admin-pw"))
}

// session is the machine's transport.
func (w *world) dial(context.Context) (sync.Transport, error) {
	if w.tr != nil {
		return w.tr()
	}
	return w.srv.Session(w.m.Identity().ID()), nil
}

// fakeDB records the calls of the broker; fail makes the named call fail.
type fakeDB struct {
	mu        gosync.Mutex
	created   []NewPGUser
	conns     []PGConn
	live      int
	templates int
	fail      map[string]error
	reaped    []string
}

func (f *fakeDB) err(op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fail[op]
}

func (f *fakeDB) CheckTemplates(_ context.Context, c PGConn, _ []string) error {
	f.mu.Lock()
	f.templates++
	f.conns = append(f.conns, c)
	f.mu.Unlock()
	return f.err("templates")
}

func (f *fakeDB) Live(context.Context, PGConn) (int, error) {
	if err := f.err("live"); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.live, nil
}

func (f *fakeDB) Create(_ context.Context, _ PGConn, u NewPGUser) error {
	if err := f.err("create"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, u)
	return nil
}

func (f *fakeDB) Reap(context.Context, PGConn) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reaped, f.fail["reap"]
}

// fetcher serves the Forgejo key set and counts fetches.
type fetcher struct {
	mu    gosync.Mutex
	n     int
	body  []byte
	err   error
	issue []string
}

func (f *fetcher) fetch(_ context.Context, iss *Issuer) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	f.issue = append(f.issue, iss.Name)
	return f.body, f.err
}

// broker returns a broker of the world with a fake DB and the Forgejo fetcher.
func (w *world) broker(db DynamicDB, f *fetcher) *Broker {
	ref, _ := ParseRef("symbolon://broker/policy")
	return &Broker{Source: NewMachineSource(w.m, w.dial, 0, w.now), PolicyRef: ref, Keys: &KeySets{Fetch: f.fetch,
		Now: w.now}, DB: db, Now: w.now, Start: time.Unix(t0-3600, 0), Replay: &ReplayCache{}, Rates: &RoleRates{}}
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func want(t testing.TB, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

// noSecret fails if s contains any of the secret values of the tests. A JWT of the fixtures starts with
// "eyJhbGci" (base64url of `{"alg`); the bare prefix "eyJ" (3 bytes) turns up by chance in a sealed answer of several
// KiB (about once in 2000 runs), so the check uses 8 bytes.
func noSecret(t testing.TB, s string) {
	t.Helper()
	for _, v := range []string{"k-123", "admin-pw", "PRIVATE KEY", "eyJhbGci"} {
		if strings.Contains(s, v) {
			t.Fatalf("secret %q leaked: %s", v, s)
		}
	}
}

var _ = fmt.Sprint

// malleated returns the ES256 signature (r, n − s), which verifies as well.
func malleated(sig []byte) []byte {
	s := new(big.Int).SetBytes(sig[32:])
	return append(append([]byte(nil), sig[:32]...),
		new(big.Int).Sub(elliptic.P256().Params().N, s).FillBytes(make([]byte, 32))...)
}
