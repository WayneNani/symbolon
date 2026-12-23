package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/broker/tokens"
)

// Secrets of the token services in the tests; none of them may appear in a log or an error body.
const (
	botPassword = "bot-pw-0123"
	idpSecret   = "idp-pw-4567"
	ghToken     = "ghs_installation-token-secret"
	idpToken    = "oauth-access-token-secret"
	upstreamMsg = "upstream-body-must-not-leak"
	pvePassword = "pve-pw-8901"
	pveSecret   = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	haRefresh   = "ha-refresh-token-2345"
	haToken     = "ha-access-token-secret"
	haRotated   = "ha-rotated-refresh-6789"
)

// cfParent and cfValue are the parent token and a minted token of the Cloudflare fake, built at run time.
var (
	cfParent = strings.Repeat("Pa_", 13) + "x"
	cfValue  = strings.Repeat("Mi-", 13) + "y"
	cfZone   = strings.Repeat("b2", 16)
	cfGroup  = strings.Repeat("c3", 16)
)

// services fakes the token services on one server: Forgejo (a bot user's tokens), a GitHub App installation, an
// OAuth 2.0 token endpoint, Home Assistant's token endpoint (refresh token grant), the API tokens of a Proxmox VE
// user and the user tokens of Cloudflare. It answers every request with fail when that is set.
type services struct {
	mu      gosync.Mutex
	now     func() time.Time
	tokens  map[int64]string // Forgejo: token id → name
	next    int64
	fail    int
	created []string          // the names of the created Forgejo tokens
	idpTTL  int               // expires_in of the IdP
	ghBody  []string          // the bodies of the GitHub requests
	pve     []string          // Proxmox token ids
	pveLog  int               // Proxmox logins
	cf      map[string]string // Cloudflare: token id → name
	cfNext  int
	haRot   bool // Home Assistant answers with another refresh token
}

func newServices(now func() time.Time) *services {
	return &services{now: now, tokens: map[int64]string{}, idpTTL: 300, cf: map[string]string{}}
}

// forgejoValue is the token value of a Forgejo token id.
func forgejoValue(id int64) string { return fmt.Sprintf("%040x", id) }

func (s *services) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(s.fail)
		_, _ = w.Write([]byte(`{"message":"` + upstreamMsg + `"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	const fj = "/api/v1/users/agent-bot/tokens"
	if strings.HasPrefix(r.URL.Path, fj) {
		if _, pw, _ := r.BasicAuth(); pw != botPassword {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == fj:
		var body struct {
			Name   string   `json:"name"`
			Scopes []string `json:"scopes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.next++
		s.tokens[s.next] = body.Name
		s.created = append(s.created, body.Name)
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"id":%d,"sha1":%q}`, s.next, forgejoValue(s.next))
	case r.Method == http.MethodGet && r.URL.Path == fj:
		list := []map[string]any{}
		if r.URL.Query().Get("page") == "1" {
			for id, name := range s.tokens {
				list = append(list, map[string]any{"id": id, "name": name})
			}
		}
		_ = json.NewEncoder(w).Encode(list)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, fj+"/"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, fj+"/"), 10, 64)
		delete(s.tokens, id)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && r.URL.Path == "/app/installations/7/access_tokens":
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		s.ghBody = append(s.ghBody, b.String())
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":%q,"expires_at":%q}`, ghToken,
			s.now().Add(time.Hour).UTC().Format(time.RFC3339))
	case r.Method == http.MethodPost && r.URL.Path == "/token":
		if _, pw, _ := r.BasicAuth(); pw != idpSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":%d}`, idpToken, s.idpTTL)
	case r.Method == http.MethodPost && r.URL.Path == "/auth/token":
		s.serveHA(w, r)
	case strings.HasPrefix(r.URL.Path, "/api2/json/access/"):
		s.servePVE(w, r)
	case strings.HasPrefix(r.URL.Path, "/client/v4/user/tokens"):
		s.serveCF(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// serveHA answers the refresh token grant of the public client "https://agent.example.org/".
func (s *services) serveHA(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if _, _, basic := r.BasicAuth(); basic || r.PostForm.Get("grant_type") != "refresh_token" ||
		r.PostForm.Get("refresh_token") != haRefresh || r.PostForm.Get("client_id") != "https://agent.example.org/" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	rotated := ""
	if s.haRot {
		rotated = `,"refresh_token":"` + haRotated + `"`
	}
	_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":1800%s}`, haToken, rotated)
}

// servePVE serves the access API of Proxmox VE for the user agent-bot@pve.
func (s *services) servePVE(w http.ResponseWriter, r *http.Request) {
	const base = "/api2/json/access/users/agent-bot@pve/token"
	if r.URL.Path == "/api2/json/access/ticket" {
		_ = r.ParseForm()
		if r.PostForm.Get("username") != "agent-bot@pve" || r.PostForm.Get("password") != pvePassword {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		s.pveLog++
		_, _ = w.Write([]byte(`{"data":{"ticket":"PVE:agent-bot@pve:1::sig","CSRFPreventionToken":"1:csrf"}}`))
		return
	}
	if r.Header.Get("Cookie") != "PVEAuthCookie=PVE:agent-bot@pve:1::sig" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	id, sub := strings.CutPrefix(r.URL.Path, base+"/")
	switch {
	case r.Method == http.MethodPost && sub:
		s.pve = append(s.pve, id)
		_, _ = fmt.Fprintf(w, `{"data":{"full-tokenid":"agent-bot@pve!%s","value":%q}}`, id, pveSecret)
	case r.Method == http.MethodGet && r.URL.Path == base:
		list := []map[string]any{}
		for _, id := range s.pve {
			list = append(list, map[string]any{"tokenid": id})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": list})
	case r.Method == http.MethodDelete && sub:
		s.pve = slices.DeleteFunc(s.pve, func(x string) bool { return x == id })
		_, _ = w.Write([]byte(`{"data":null}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// serveCF serves the user tokens of Cloudflare.
func (s *services) serveCF(w http.ResponseWriter, r *http.Request) {
	const base = "/client/v4/user/tokens"
	if r.Header.Get("Authorization") != "Bearer "+cfParent {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	id, sub := strings.CutPrefix(r.URL.Path, base+"/")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == base:
		var body struct {
			Name      string `json:"name"`
			ExpiresOn string `json:"expires_on"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.cfNext++
		id := fmt.Sprintf("%032x", s.cfNext)
		s.cf[id] = body.Name
		_, _ = fmt.Fprintf(w, `{"success":true,"result":{"id":%q,"name":%q,"expires_on":%q,"value":%q}}`, id,
			body.Name, body.ExpiresOn, cfValue)
	case r.Method == http.MethodGet && r.URL.Path == base:
		list := []map[string]any{}
		for id, name := range s.cf {
			list = append(list, map[string]any{"id": id, "name": name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": list})
	case r.Method == http.MethodDelete && sub:
		delete(s.cf, id)
		_, _ = w.Write([]byte(`{"success":true}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// live returns the names of the Forgejo tokens that exist.
func (s *services) live() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, n := range s.tokens {
		out = append(out, n)
	}
	return out
}

// agentRolesJSON returns the agent roles of the tests: Forgejo (ttl 10m, 3 per hour), a GitHub App (defaults) and
// an OAuth 2.0 client (ttl 1h), all at url.
func agentRolesJSON(url string) []any {
	return []any{
		map[string]any{"name": "forgejo-ci", "ttl": "10m", "max_per_hour": 3, "forgejo": map[string]any{"url": url,
			"user": "agent-bot", "password": "symbolon://broker/agent-bot", "scopes": []string{"read:repository"},
			"ca": "symbolon://broker/svc-ca"}},
		map[string]any{"name": "gh", "github_app": map[string]any{"api": url, "app_id": 1, "installation_id": 7,
			"key": "symbolon://broker/gh-key", "repositories": []string{"web"},
			"permissions": map[string]any{"issues": "write"}}},
		map[string]any{"name": "idp", "ttl": "1h", "oauth2": map[string]any{"token_url": url + "/token",
			"client_id": "agent", "client_secret": "symbolon://broker/idp-secret", "scopes": []string{"api.read"},
			"audience": "api", "ca": "symbolon://broker/svc-ca"}},
		map[string]any{"name": "deploy-ssh", "ttl": "20m", "ssh": map[string]any{"ca": "prod",
			"principals": []string{"deploy"}, "force_command": "timeout 600 /usr/bin/deploy",
			"extensions": []string{"permit-pty"}, "source_addresses": []string{"192.0.2.0/24"},
			"hosts": []any{
				map[string]any{"name": "web-01.example.org", "keys": []string{sshHostLine(0), sshHostLine(1)}},
				map[string]any{"name": "web-02.example.org:2222", "keys": []string{sshHostLine(2)}, "ca": true},
			}}},
		map[string]any{"name": "pve", "ttl": "30m", "proxmox": map[string]any{"url": url, "user": "agent-bot@pve",
			"password": "symbolon://broker/pve-bot", "ca": "symbolon://broker/svc-ca"}},
		map[string]any{"name": "cf", "cloudflare": map[string]any{"api": url + "/client/v4",
			"token": "symbolon://broker/cf-parent", "policies": []any{map[string]any{"effect": "allow",
				"permission_groups": []any{map[string]any{"id": cfGroup}},
				"resources":         map[string]any{"com.cloudflare.api.account.zone." + cfZone: "*"}}},
			"request_ips": []string{"192.0.2.0/24"}}},
		map[string]any{"name": "ha", "ttl": "1h", "oauth2": map[string]any{"token_url": url + "/auth/token",
			"grant": "refresh_token", "client_id": "https://agent.example.org/",
			"refresh_token": "symbolon://broker/ha-refresh", "ca": "symbolon://broker/svc-ca"}},
	}
}

var (
	hostKeysOnce gosync.Once
	hostKeys     []*crypto.SSHKey
)

// sshHostKey returns the i-th of four Ed25519 host keys of the tests (0, 1: web-01; 2: the host CA of web-02).
func sshHostKey(i int) *crypto.SSHKey {
	hostKeysOnce.Do(func() {
		for range 4 {
			k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
			hostKeys = append(hostKeys, k)
		}
	})
	return hostKeys[i]
}

// sshHostLine returns the authorized_keys line of the i-th host key.
func sshHostLine(i int) string { return sshHostKey(i).AuthorizedKey("host") }

// agentRolesOf returns the agent role i of a policy map.
func agentRolesOf(m map[string]any, i int) map[string]any {
	return m["agent_roles"].([]any)[i].(map[string]any)
}

// adapterOf returns the adapter member of agent role i.
func adapterOf(m map[string]any, i int, kind string) map[string]any {
	return agentRolesOf(m, i)[kind].(map[string]any)
}

// agentPolicy is the test policy with the agent roles at url.
func agentPolicy(url string, mod func(m map[string]any)) string {
	return policyJSON(func(m map[string]any) {
		m["agent_roles"] = agentRolesJSON(url)
		if mod != nil {
			mod(m)
		}
	})
}

// ghKeyPEM is the GitHub App key of the tests (PKCS #1).
func ghKeyPEM() string {
	testKeys()
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
}

// agentScene is the broker world with agent roles, the fake services over TLS, a handler and an agent identity.
type agentScene struct {
	t        testing.TB
	w        *world
	b        *Broker
	h        *Handler
	svc      *services
	srv      *httptest.Server
	audit    *bytes.Buffer
	log      *bytes.Buffer
	agentKey *crypto.AuthorityKeys
	agentID  logs.ID
	req      *agent.Request  // the request of the last redemption
	dec      *agent.Decision // its decision
	tok      *agent.Token    // the token of the last open
}

func newAgentScene(t testing.TB) *agentScene {
	t.Helper()
	w := newWorld(t)
	w.clock.Store(t0 + 10)
	s := &agentScene{t: t, w: w, svc: newServices(w.now), audit: &bytes.Buffer{}, log: &bytes.Buffer{},
		agentKey: crypto.GenerateAuthorityKeys(), agentID: logs.ID{0xa6, 0xe7}}
	s.srv = httptest.NewTLSServer(s.svc)
	t.Cleanup(s.srv.Close)
	w.seed(agentPolicy(s.srv.URL, nil))
	w.put(loginItem("agent-bot", "agent-bot", botPassword))
	w.put(apiKey("gh-key", ghKeyPEM()))
	w.put(apiKey("idp-secret", idpSecret))
	w.put(loginItem("pve-bot", "agent-bot@pve", pvePassword))
	w.put(apiKey("cf-parent", cfParent))
	w.put(apiKey("ha-refresh", haRefresh))
	w.put(apiKey("svc-ca", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.srv.Certificate().Raw}))))
	s.b = w.broker(&fakeDB{}, &fetcher{body: jwks2()})
	s.b.Self = s.b.Source.(*MachineSource)
	pool := x509.NewCertPool()
	pool.AddCert(s.srv.Certificate())
	s.b.HTTPClient = func(roots *x509.CertPool) *http.Client {
		if roots == nil {
			roots = pool // GitHub has no ca member: the tests trust the fake in place of the system roots
		}
		return tokens.NewClient(roots)
	}
	ok(t, s.b.RefreshPolicy(context.Background()))
	s.h = NewHandler(s.b, NewAudit(w.now, nil, s.audit), slog.New(slog.NewJSONHandler(s.log, nil)), w.now)
	return s
}

// redemption returns the redemption of a new request of the scene's agent that the admin device approved for role
// with a window of window seconds at the clock.
func (s *agentScene) redemption(role string, window uint64) *agent.Redemption {
	s.t.Helper()
	owner := s.w.admin.Log()
	r, err := agent.NewRequest(agent.Params{Account: owner.Account(), Agent: s.agentID, Handle: "forgejo",
		Host: "api.example.org", Mode: agent.ModeProxy, Window: window}, s.w.unix())
	ok(s.t, err)
	bk := s.w.m.Identity().Keys()
	kid := bk.Kid()
	sec := items.AgentSecret{Handle: "forgejo", Hosts: []string{"api.example.org"}, Window: window,
		Broker: &items.AgentBroker{Machine: items.ID(s.w.m.Identity().ID()), Kid: kid[:], Role: role}}
	env, err := agent.DecideBroker(s.w.admin.Identity(), s.agentKey.Bundle(), bk.Bundle(), r, sec,
		s.w.admin.Authority(), s.w.unix())
	ok(s.t, err)
	d, err := agent.OpenDecision(s.agentKey, owner, r, env)
	ok(s.t, err)
	s.req, s.dec = r, d
	return &agent.Redemption{V: agent.Version, Agent: s.agentID, Request: r.Request, Grant: d.Grant}
}

// post sends a body with a content type to /v1/agent.
func (s *agentScene) post(ctype string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, agent.RedeemPath, bytes.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, req)
	return rec
}

// redeem posts a redemption and returns the answer.
func (s *agentScene) redeem(red *agent.Redemption) *httptest.ResponseRecorder {
	return s.post(agent.RedeemType, red.Encode())
}

// open decodes a 200 answer and opens its token for the last request.
func (s *agentScene) open(rec *httptest.ResponseRecorder) *agent.Token {
	s.t.Helper()
	if rec.Code != http.StatusOK {
		s.t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	a, err := agent.DecodeRedeemed(rec.Body.Bytes())
	ok(s.t, err)
	b, err := crypto.ParseBundle(a.Bundle)
	ok(s.t, err)
	if b.Kid() != s.w.m.Identity().Keys().Kid() {
		s.t.Fatal("another bundle")
	}
	tok, err := agent.OpenToken(s.agentKey, b, s.w.m.Identity().ID(), s.req, s.dec, a.Token)
	ok(s.t, err)
	s.tok = tok
	return tok
}

// TestAgentHandler: the endpoint of BR-39 with every status of BR-39…BR-42.
func TestAgentHandler(t *testing.T) {
	s := newAgentScene(t)
	red := s.redemption("forgejo-ci", 120)
	rec := s.redeem(red)
	for k, v := range map[string]string{"Content-Type": agent.RedeemType, "Cache-Control": "no-store",
		"X-Content-Type-Options": "nosniff"} {
		if rec.Header().Get(k) != v {
			t.Errorf("%s: %q", k, rec.Header().Get(k))
		}
	}
	tok := s.open(rec)
	if string(tok.Value) != forgejoValue(1) || tok.Expires != uint64(t0+10+120) {
		t.Fatalf("token: %d", tok.Expires)
	}
	// The same grant again is a replay (one token per grant).
	if rec := s.redeem(red); rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "unauthorized" {
		t.Fatalf("replay: %d", rec.Code)
	}
	if n := len(s.svc.created); n != 1 {
		t.Fatalf("%d tokens minted", n)
	}
	cases := []struct {
		name  string
		setup func(s *agentScene) []byte // returns the body
		ctype string
		code  int
		err   string
	}{
		{"no content type", func(s *agentScene) []byte { return s.redemption("forgejo-ci", 120).Encode() }, "", 400, "bad_request"},
		{"bad content type", func(s *agentScene) []byte { return s.redemption("forgejo-ci", 120).Encode() }, "a/b/c", 400,
			"bad_request"},
		{"bad parameter", func(s *agentScene) []byte { return s.redemption("forgejo-ci", 120).Encode() },
			agent.RedeemType + "; =x", 400, "bad_request"},
		{"json", func(s *agentScene) []byte { return s.redemption("forgejo-ci", 120).Encode() }, "application/json", 400,
			"bad_request"},
		{"garbage", func(s *agentScene) []byte { return []byte{0xff} }, agent.RedeemType, 400, "bad_request"},
		{"too large", func(s *agentScene) []byte { return make([]byte, agent.MaxRedeem+1) }, agent.RedeemType, 400,
			"bad_request"},
		{"other agent", func(s *agentScene) []byte {
			r := s.redemption("forgejo-ci", 120)
			r.Agent = logs.ID{1}
			return r.Encode()
		}, agent.RedeemType, 401, "unauthorized"},
		{"window over", func(s *agentScene) []byte {
			r := s.redemption("forgejo-ci", 120)
			s.w.clock.Add(120)
			return r.Encode()
		}, agent.RedeemType, 401, "unauthorized"},
		{"unknown role", func(s *agentScene) []byte { return s.redemption("nope", 120).Encode() }, agent.RedeemType, 403,
			"forbidden"},
		{"upstream", func(s *agentScene) []byte {
			s.svc.fail = http.StatusInternalServerError
			return s.redemption("forgejo-ci", 120).Encode()
		}, agent.RedeemType, 502, "bad_gateway"},
		{"no machine", func(s *agentScene) []byte {
			s.b.Self = nil
			return s.redemption("forgejo-ci", 120).Encode()
		}, agent.RedeemType, 503, "unavailable"},
		{"unreachable", func(s *agentScene) []byte {
			s.w.tr = func() (sync.Transport, error) { return nil, fmt.Errorf("down: %w", machine.ErrUnreachable) }
			return s.redemption("forgejo-ci", 120).Encode()
		}, agent.RedeemType, 503, "unavailable"},
		{"no fresh policy", func(s *agentScene) []byte {
			s.w.clock.Add(int64(DefaultPolicyMaxAge/time.Second) + 1)
			return s.redemption("forgejo-ci", 120).Encode()
		}, agent.RedeemType, 503, "unavailable"},
		{"replay cache full", func(s *agentScene) []byte {
			s.b.Replay = &ReplayCache{Max: 1}
			ok(t, s.b.Replay.Insert([32]byte{1}, s.w.now().Add(time.Hour), s.w.now()))
			return s.redemption("forgejo-ci", 120).Encode()
		}, agent.RedeemType, 503, "unavailable"},
	}
	for _, c := range cases {
		s := newAgentScene(t)
		body := c.setup(s)
		rec := s.post(c.ctype, body)
		if rec.Code != c.code {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
			continue
		}
		if e := errorCode(t, rec); e != c.err {
			t.Errorf("%s: %s", c.name, e)
		}
		if rec.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s: %s", c.name, rec.Header().Get("Content-Type"))
		}
		if strings.Contains(rec.Body.String(), upstreamMsg) {
			t.Errorf("%s: the upstream body leaked", c.name)
		}
	}
	// A media type with parameters is application/cbor; another method is 405, another path 404.
	s = newAgentScene(t)
	s.open(s.post(agent.RedeemType+"; charset=binary", s.redemption("forgejo-ci", 120).Encode()))
	if rec := post(s.h, agent.RedeemPath, http.MethodGet, "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatal(rec.Code)
	}
	if rec := post(s.h, agent.RedeemPath+"/x", http.MethodPost, "", ""); rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
}

// TestAgentRateLimits: the global bucket applies before anything is read, the role's max_per_hour after the grant
// check and before minting; agent roles count apart from CI roles (BR-32, BR-39, BR-41).
func TestAgentRateLimits(t *testing.T) {
	s := newAgentScene(t)
	s.h.global = newBucket(0, 0)
	if rec := s.post("text/plain", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("global: %d", rec.Code)
	}
	s = newAgentScene(t)
	// A CI role of the same name has used up its own limit; the agent role is not affected.
	for range 5 {
		s.b.Rates.Allow("forgejo-ci", 1, s.w.now())
	}
	// Each agent role counts on its own: three tokens of another role leave the three of forgejo-ci.
	for range 3 {
		s.open(s.redeem(s.redemption("gh", 120)))
	}
	for i := range 3 {
		s.open(s.redeem(s.redemption("forgejo-ci", 120)))
		if n := len(s.svc.created); n != i+1 {
			t.Fatal(n)
		}
	}
	s.w.clock.Add(10)
	red := s.redemption("forgejo-ci", 3600)
	if rec := s.redeem(red); rec.Code != http.StatusTooManyRequests || errorCode(t, rec) != "rate_limited" {
		t.Fatalf("role limit: %d", rec.Code)
	}
	// The refused grant was not used up: an hour after the first issuances it is redeemed within its window.
	s.w.clock.Add(3590)
	ok(t, s.b.RefreshPolicy(context.Background()))
	s.open(s.redeem(red))
	// The global bucket counts every request of both endpoints.
	s.h.global = newBucket(0, 1)
	if rec := post(s.h, ExchangePath, http.MethodPost, "Bearer x", `{"role":"deploy"}`); rec.Code != 401 {
		t.Fatal(rec.Code)
	}
	if rec := s.redeem(s.redemption("forgejo-ci", 120)); rec.Code != http.StatusTooManyRequests {
		t.Fatal(rec.Code)
	}
}

// TestAgentMint: the three adapters, the ttl of BR-42 (the role's or the rest of the window, the shorter) and the
// token's end (the service's, at most now + ttl).
func TestAgentMint(t *testing.T) {
	s := newAgentScene(t)
	// Forgejo: the role's ttl (10m) is shorter than the window (1h); the name carries the end.
	tok := s.open(s.redeem(s.redemption("forgejo-ci", 3600)))
	end := t0 + 10 + 600
	if tok.Expires != uint64(end) || !strings.HasSuffix(s.svc.created[0], "-"+strconv.FormatInt(end, 10)) {
		t.Fatalf("forgejo: %d %s", tok.Expires, s.svc.created[0])
	}
	// The rest of the window is shorter: 120 s of which 30 s have passed.
	red := s.redemption("forgejo-ci", 120)
	s.w.clock.Add(30)
	tok = s.open(s.redeem(red))
	if tok.Expires != uint64(t0+10+120) {
		t.Fatalf("window: %d", tok.Expires)
	}
	// A clock between two seconds: Forgejo rounds the end up, the token ends at most at now + ttl.
	s.b.Now = func() time.Time { return s.w.now().Add(500 * time.Millisecond) }
	tok = s.open(s.redeem(s.redemption("forgejo-ci", 3600)))
	if want := uint64(s.w.clock.Load() + 600); tok.Expires != want {
		t.Fatalf("rounded: %d, want %d", tok.Expires, want)
	}
	s.b.Now = s.w.now
	// GitHub: the installation token (one hour at GitHub) ends with the window for the agent.
	tok = s.open(s.redeem(s.redemption("gh", 300)))
	if string(tok.Value) != ghToken || tok.Expires != uint64(s.w.clock.Load()+300) {
		t.Fatalf("github: %d", tok.Expires)
	}
	if s.svc.ghBody[0] != `{"repositories":["web"],"permissions":{"issues":"write"}}` {
		t.Fatal(s.svc.ghBody[0])
	}
	// OAuth 2.0: the IdP's expires_in (300 s) is shorter than ttl and window (1h).
	tok = s.open(s.redeem(s.redemption("idp", 3600)))
	if string(tok.Value) != idpToken || tok.Expires != uint64(s.w.clock.Load()+300) {
		t.Fatalf("oauth2: %d", tok.Expires)
	}
}

// TestAgentCredentials: credentials and CA bundles that do not resolve or parse refuse the issuance (502).
func TestAgentCredentials(t *testing.T) {
	pemLess := "agent role %s: the ca holds no PEM certificate"
	for name, c := range map[string]struct {
		role   string
		mod    func(s *agentScene)
		reason string
	}{
		"forgejo password missing": {"forgejo-ci", func(s *agentScene) { s.w.del("agent-bot") },
			"reference symbolon://broker/agent-bot matches 0 items"},
		"forgejo ca missing": {"forgejo-ci", func(s *agentScene) { s.w.del("svc-ca") },
			"reference symbolon://broker/svc-ca matches 0 items"},
		"forgejo ca no PEM": {"forgejo-ci", func(s *agentScene) { s.w.put(apiKey("svc-ca", "no pem")) },
			fmt.Sprintf(pemLess, "forgejo-ci")},
		"github key missing": {"gh", func(s *agentScene) { s.w.del("gh-key") },
			"reference symbolon://broker/gh-key matches 0 items"},
		"github key not RSA": {"gh", func(s *agentScene) { s.w.put(apiKey("gh-key", testCA())) },
			"agent role gh: the key is not an RSA private key of 2048…8192 bits"},
		"oauth2 secret missing": {"idp", func(s *agentScene) { s.w.del("idp-secret") },
			"reference symbolon://broker/idp-secret matches 0 items"},
		"oauth2 ca no PEM": {"idp", func(s *agentScene) { s.w.put(apiKey("svc-ca", "no pem")) },
			fmt.Sprintf(pemLess, "idp")},
		"oauth2 wrong secret": {"idp", func(s *agentScene) { s.w.put(apiKey("idp-secret", "wrong")) },
			"agent role idp: tokens: upstream failure: POST 127.0.0.1"},
		"oauth2 refresh missing": {"ha", func(s *agentScene) { s.w.del("ha-refresh") },
			"reference symbolon://broker/ha-refresh matches 0 items"},
		"oauth2 ca missing": {"ha", func(s *agentScene) { s.w.del("svc-ca") },
			"reference symbolon://broker/svc-ca matches 0 items"},
		"oauth2 wrong refresh token": {"ha", func(s *agentScene) { s.w.put(apiKey("ha-refresh", "old")) },
			"agent role ha: tokens: upstream failure: POST 127.0.0.1"},
		"proxmox password missing": {"pve", func(s *agentScene) { s.w.del("pve-bot") },
			"reference symbolon://broker/pve-bot matches 0 items"},
		"proxmox ca no PEM": {"pve", func(s *agentScene) { s.w.put(apiKey("svc-ca", "no pem")) },
			fmt.Sprintf(pemLess, "pve")},
		"proxmox wrong password": {"pve", func(s *agentScene) { s.w.put(loginItem("pve-bot", "x", "wrong")) },
			"agent role pve: tokens: upstream failure: POST 127.0.0.1"},
		"cloudflare token missing": {"cf", func(s *agentScene) { s.w.del("cf-parent") },
			"reference symbolon://broker/cf-parent matches 0 items"},
		"cloudflare wrong token": {"cf", func(s *agentScene) { s.w.put(apiKey("cf-parent", "wrong")) },
			"agent role cf: tokens: upstream failure: POST 127.0.0.1"},
	} {
		s := newAgentScene(t)
		c.mod(s)
		rec := s.redeem(s.redemption(c.role, 120))
		if rec.Code != http.StatusBadGateway {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
		var line struct {
			Reason string `json:"reason"`
		}
		ok(t, json.Unmarshal(s.audit.Bytes(), &line))
		if !strings.Contains(line.Reason, ErrUpstream.Error()+": "+c.reason) {
			t.Errorf("%s: %s", name, line.Reason)
		}
		noAgentSecret(t, s.audit.String()+s.log.String()+rec.Body.String())
	}
}

// noAgentSecret fails if s contains a credential or a token of the agent tests.
func noAgentSecret(t testing.TB, s string) {
	t.Helper()
	noSecret(t, s)
	for _, v := range []string{botPassword, idpSecret, ghToken, idpToken, forgejoValue(1), forgejoValue(2),
		upstreamMsg, pvePassword, pveSecret, haRefresh, haToken, haRotated, cfParent, cfValue,
		"PVE:agent-bot@pve:1::sig"} {
		if strings.Contains(s, v) {
			t.Fatalf("secret %q leaked: %s", v, s)
		}
	}
}

// TestAgentAudit: one audit line per /v1/agent request with kind agent and the members of BR-44, never the grant,
// the token or a credential (B23); exchange lines keep their members.
func TestAgentAudit(t *testing.T) {
	s := newAgentScene(t)
	red := s.redemption("forgejo-ci", 120)
	s.open(s.redeem(red))
	s.redeem(red)                       // a replay
	s.post(agent.RedeemType, []byte{1}) // not a redemption
	s.svc.fail = http.StatusInternalServerError
	s.redeem(s.redemption("forgejo-ci", 120))
	post(s.h, ExchangePath, http.MethodPost, "Bearer "+token(nil), `{"role":"secrets-only"}`)
	n, err := VerifyChain(s.audit.Bytes())
	ok(t, err)
	if n != 5 {
		t.Fatalf("%d lines", n)
	}
	lines := strings.Split(strings.TrimSpace(s.audit.String()), "\n")
	var recs []map[string]any
	for _, l := range lines {
		var m map[string]any
		ok(t, json.Unmarshal([]byte(l), &m))
		recs = append(recs, m)
	}
	issued := recs[0]
	want := map[string]any{"kind": "agent", "outcome": "issued", "status": float64(200),
		"agent": s.agentID.String(), "request": red.Request.String(), "role": "forgejo-ci", "handle": "forgejo",
		"host": "api.example.org", "mode": "proxy", "approver": s.w.admin.Authority().String(),
		"token_ref": s.svc.created[0], "expires": time.Unix(t0+10+120, 0).UTC().Format(time.RFC3339)}
	for k, v := range want {
		if issued[k] != v {
			t.Errorf("%s: %v, want %v", k, issued[k], v)
		}
	}
	if _, ok := issued["policy"]; !ok {
		t.Error("policy")
	}
	if !strings.HasPrefix(s.svc.created[0], "symbolon-broker-") {
		t.Fatal(s.svc.created[0])
	}
	replay := recs[1]
	if replay["outcome"] != "refused" || replay["status"] != float64(401) || replay["role"] != "forgejo-ci" ||
		replay["reason"] == nil || replay["token_ref"] != nil {
		t.Fatalf("replay: %v", replay)
	}
	if bad := recs[2]; bad["kind"] != "agent" || bad["status"] != float64(400) || bad["agent"] != nil {
		t.Fatalf("bad: %v", bad)
	}
	if up := recs[3]; up["status"] != float64(502) || up["token_ref"] != nil {
		t.Fatalf("upstream: %v", up)
	}
	// An exchange line has none of the agent members.
	for _, k := range []string{"kind", "agent", "request", "handle", "host", "mode", "approver", "token_ref",
		"expires"} {
		if _, ok := recs[4][k]; ok {
			t.Errorf("exchange line has %s", k)
		}
	}
	// No grant, token or credential in a line or the log.
	noAgentSecret(t, s.audit.String()+s.log.String())
	for _, l := range lines[:4] {
		if strings.Contains(l, "grant\"") || len(l) > 1024 {
			t.Fatalf("grant in the line: %s", l)
		}
	}
}

// TestReapTokens: the reaper of BR-43 deletes the expired broker tokens of every Forgejo role, leaves other names
// alone, and is wired into the periodic reaper with its log lines.
func TestReapTokens(t *testing.T) {
	s := newAgentScene(t)
	ctx := context.Background()
	s.open(s.redeem(s.redemption("forgejo-ci", 120)))
	s.open(s.redeem(s.redemption("forgejo-ci", 600)))
	s.svc.mu.Lock()
	s.svc.tokens[99] = "laptop"
	s.svc.mu.Unlock()
	out, err := s.b.ReapTokens(ctx)
	ok(t, err)
	if out["forgejo-ci"] != 0 || len(out) != 3 || len(s.svc.live()) != 3 {
		t.Fatal(out, s.svc.live())
	}
	s.w.clock.Add(121)
	var lb bytes.Buffer
	reap(ctx, s.b, newLogger(&lb))
	if live := s.svc.live(); len(live) != 2 || !strings.Contains(lb.String(), `"msg":"agent tokens deleted","role":"forgejo-ci","count":1`) {
		t.Fatalf("%v %s", live, lb.String())
	}
	s.w.clock.Add(600)
	out, err = s.b.ReapTokens(ctx)
	ok(t, err)
	if out["forgejo-ci"] != 1 || len(s.svc.live()) != 1 || s.svc.live()[0] != "laptop" {
		t.Fatal(out, s.svc.live())
	}
	// Nothing to delete is not logged; failures are.
	lb.Reset()
	reap(ctx, s.b, newLogger(&lb))
	if strings.Contains(lb.String(), "agent tokens deleted") {
		t.Fatal(lb.String())
	}
	s.svc.fail = http.StatusInternalServerError
	reap(ctx, s.b, newLogger(&lb))
	if !strings.Contains(lb.String(), `"msg":"agent token reaper"`) {
		t.Fatal(lb.String())
	}
	noAgentSecret(t, lb.String())
	s.svc.fail = 0
	s.w.del("agent-bot")
	if _, err := s.b.ReapTokens(ctx); !errors.Is(err, ErrUpstream) {
		t.Fatal(err)
	}
	// Without a policy there is nothing to reap.
	b2 := s.w.broker(&fakeDB{}, &fetcher{})
	if out, err := b2.ReapTokens(ctx); out != nil || err != nil {
		t.Fatal(out, err)
	}
}

// TestMachineSourceOwner: the owner sync of the broker's machine is live (no cache) and serialised with the vault
// fetches.
func TestMachineSourceOwner(t *testing.T) {
	w := newWorld(t)
	s := NewMachineSource(w.m, w.dial, 0, w.now)
	ctx := context.Background()
	l, err := s.Owner(ctx)
	ok(t, err)
	if l.Account() != w.admin.Log().Account() {
		t.Fatal("account")
	}
	keys, id := s.Keys()
	if keys.Kid() != w.m.Identity().Keys().Kid() || id != w.m.Identity().ID() {
		t.Fatal("keys")
	}
	w.tr = func() (sync.Transport, error) { return nil, machine.ErrUnreachable }
	if _, err := s.Owner(ctx); !errors.Is(err, machine.ErrUnreachable) {
		t.Fatal(err)
	}
	w.tr = nil
	s.lock <- struct{}{}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Owner(cctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	<-s.lock
}

// TestAgentRestart (BR-41): a grant redeemed before a restart is not redeemed again after it, also when the approving
// device's clock ran ahead; the answer names the restart, and an approval after the fence works.
func TestAgentRestart(t *testing.T) {
	s := newAgentScene(t)
	ahead := func() *agent.Redemption { // approved by a device whose clock is agent.MaxAhead ahead
		s.w.clock.Add(agent.MaxAhead)
		defer s.w.clock.Add(-agent.MaxAhead)
		return s.redemption("forgejo-ci", 300)
	}
	reds := []*agent.Redemption{s.redemption("forgejo-ci", 300), ahead()}
	for _, red := range reds {
		if rec := s.redeem(red); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	}
	s.b.Start, s.b.Replay, s.b.Rates = s.w.now(), &ReplayCache{}, &RoleRates{} // a new process
	for i, red := range reds {
		rec := s.redeem(red)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"`+agent.RedeemRestarted+`"`) {
			t.Fatalf("grant %d after the restart: %d %s", i, rec.Code, rec.Body)
		}
	}
	if len(s.svc.created) != 2 {
		t.Fatalf("minted %q", s.svc.created)
	}
	if !strings.Contains(s.audit.String(), "restart fence") {
		t.Fatalf("audit %s", s.audit)
	}
	s.w.clock.Add(agent.MaxAhead)
	if rec := s.redeem(s.redemption("forgejo-ci", 300)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the last second of the fence: %d", rec.Code)
	}
	s.w.clock.Add(1)
	if rec := s.redeem(s.redemption("forgejo-ci", 300)); rec.Code != http.StatusOK {
		t.Fatalf("after the fence: %d %s", rec.Code, rec.Body)
	}
}

// TestGrantReplayKey: the replay key of BR-41 is SHA-256("agent-grant" ‖ request id).
func TestGrantReplayKey(t *testing.T) {
	id := logs.ID{1, 2, 3}
	if GrantReplayKey(id) != sha256.Sum256(append([]byte("agent-grant"), id[:]...)) {
		t.Fatal("key")
	}
}

// FuzzAgentRedeem: any body posted to /v1/agent ends in a status of BR-31 without a panic or a leaked secret.
func FuzzAgentRedeem(f *testing.F) {
	s := newAgentScene(f)
	s.h.global = newBucket(1e9, 1e9)
	f.Add(s.redemption("forgejo-ci", 120).Encode())
	f.Add([]byte{0xa0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		rec := s.post(agent.RedeemType, b)
		switch rec.Code {
		case http.StatusOK, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
			http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable:
		default:
			t.Fatalf("status %d", rec.Code)
		}
		noAgentSecret(t, rec.Body.String()+s.log.String())
	})
}
