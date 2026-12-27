package broker

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/testing/harness/machineworld"
)

// sshRedemption returns the redemption of a new request for an SSH certificate (AG-20) of key at host, approved for
// role with a window of window seconds; a nil key is a request without one.
func (s *agentScene) sshRedemption(role, host string, key []byte, window uint64) *agent.Redemption {
	s.t.Helper()
	owner := s.w.Admin.Log()
	r, err := agent.NewRequest(agent.Params{Account: owner.Account(), Agent: s.agentID, Handle: "web", Hosts: []string{host},
		Mode: agent.ModeProxy, Window: window, SSHKey: key}, s.w.Unix())
	ok(s.t, err)
	bk := s.w.Machine.Identity().Keys()
	kid := bk.Kid()
	sec := items.AgentSecret{Handle: "web", Hosts: []string{host}, Window: window,
		Broker: &items.AgentBroker{Machine: items.ID(s.w.Machine.Identity().ID()), Kid: kid[:], Role: role, SSH: key != nil}}
	env, err := agent.DecideBroker(s.w.Admin.Identity(), s.agentKey.Bundle(), bk.Bundle(), r, sec,
		s.w.Admin.Authority(), s.w.Unix())
	ok(s.t, err)
	d, err := agent.OpenDecision(s.agentKey, owner, r, env)
	ok(s.t, err)
	s.req, s.dec = r, d
	return &agent.Redemption{V: agent.Version, Agent: s.agentID, Request: r.Request, Grant: d.Grant}
}

func newSSHKey(t testing.TB) *crypto.SSHKey {
	t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	ok(t, err)
	return k
}

// TestAgentSSH: an agent role of kind ssh certifies exactly the grant's key with the role's principals and options,
// for at most the role's ttl and the rest of the window, and hands out the host keys of the grant's host (BR-42).
func TestAgentSSH(t *testing.T) {
	s := newAgentScene(t)
	key := newSSHKey(t)
	red := s.sshRedemption("deploy-ssh", "web-01.example.org", key.PublicBlob(), 3600)
	tok := s.open(s.redeem(red))
	st, info, err := agent.OpenSSHToken(s.req, tok.Value)
	ok(t, err)
	now := uint64(t0 + 10)
	ca, err := crypto.ParseSSHPrivateKey([]byte(testCA()), nil)
	ok(t, err)
	if info.KeyID != "symbolon-broker:agent:"+hex.EncodeToString(red.Request[:])+":deploy-ssh" ||
		!slices.Equal(info.Principals, []string{"deploy"}) || info.ValidAfter != now-60 ||
		info.ValidBefore != now+1200 || tok.Expires != info.ValidBefore ||
		info.CriticalOptions["force-command"] != "timeout 600 /usr/bin/deploy" ||
		info.CriticalOptions["source-address"] != "192.0.2.0/24" || len(info.Extensions) != 1 ||
		string(info.CA) != string(ca.PublicBlob()) || string(info.Key) != string(key.PublicBlob()) {
		t.Fatalf("certificate: %+v", info.SSHCertSpec)
	}
	if len(st.Hosts) != 2 || string(st.Hosts[0].Key) != string(sshHostKey(0).PublicBlob()) || st.Hosts[0].CA {
		t.Fatal("host keys of web-01")
	}
	// The audit line names serial, principals, the key's fingerprint and the end; never the certificate.
	var line map[string]any
	ok(t, json.Unmarshal(s.audit.Bytes(), &line))
	audit := line["ssh"].(map[string]any)
	if line["token_ref"] != info.KeyID || audit["serial"] != float64(info.Serial) || audit["key"] != key.Fingerprint() ||
		audit["valid_before"] != time.Unix(int64(info.ValidBefore), 0).UTC().Format(time.RFC3339) ||
		line["expires"] != audit["valid_before"] || line["hosts"].([]any)[0] != "web-01.example.org" {
		t.Fatalf("audit: %v", line)
	}
	if strings.Contains(s.audit.String()+s.log.String(), strings.Fields(info.Line())[1][:40]) {
		t.Fatal("the certificate is in the audit log")
	}
	// The rest of the window is shorter than the ttl; the other host carries its host CA.
	s.open(s.redeem(s.sshRedemption("deploy-ssh", "web-02.example.org:2222", newSSHKey(t).PublicBlob(), 120)))
	st, info, err = agent.OpenSSHToken(s.req, s.tok.Value)
	ok(t, err)
	if info.ValidBefore != now+120 || len(st.Hosts) != 1 || !st.Hosts[0].CA {
		t.Fatalf("web-02: %d %v", info.ValidBefore-now, st.Hosts)
	}
	// The same grant again is a replay.
	if rec := s.redeem(red); rec.Code != http.StatusUnauthorized {
		t.Fatalf("replay: %d", rec.Code)
	}
}

// TestAgentSSHRefusals: a grant that does not fit the role's kind (400) or host (403), and a certificate whose token
// would exceed agent.MaxToken or whose CA does not parse (502). Nothing is minted at a token service.
func TestAgentSSHRefusals(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(s *agentScene) *agent.Redemption
		code   int
		reason string
	}{
		{"ssh role without key", func(s *agentScene) *agent.Redemption {
			return s.sshRedemption("deploy-ssh", "web-01.example.org", nil, 300)
		}, 400, "the agent role issues a certificate, the grant carries no ssh key"},
		{"token role with key", func(s *agentScene) *agent.Redemption {
			return s.sshRedemption("forgejo-ci", "web-01.example.org", newSSHKey(s.t).PublicBlob(), 300)
		}, 400, "the grant carries an ssh key, the agent role issues no certificate"},
		{"other host", func(s *agentScene) *agent.Redemption {
			return s.sshRedemption("deploy-ssh", "db-01.example.org", newSSHKey(s.t).PublicBlob(), 300)
		}, 403, "the host is not one of the agent role"},
		{"too large", func(s *agentScene) *agent.Redemption {
			s.policy(func(m map[string]any) {
				x := adapterOf(m, 3, "ssh")
				var principals, sources []string
				for i := range maxPrincipals {
					principals = append(principals, fmt.Sprintf("%s%02d", strings.Repeat("p", maxPrincipal-2), i))
					sources = append(sources, fmt.Sprintf("2001:db8:aaaa:bbbb:cccc:dddd:eeee:%04x/128", i))
				}
				x["principals"], x["source_addresses"] = principals, sources
				x["force_command"] = strings.Repeat("c", maxForceCommand)
				sshHostOf(m, 0)["keys"] = repeatStrings(rsaHostLine(s.t), agent.MaxSSHHostKeys)
			})
			return s.sshRedemption("deploy-ssh", "web-01.example.org", newSSHKey(s.t).PublicBlob(), 300)
		}, 502, "agent role deploy-ssh: the certificate and the host keys exceed 8192 bytes"},
		{"ca", func(s *agentScene) *agent.Redemption {
			s.w.Put(sshKeyItem("ssh-ca", "not a key", ""))
			return s.sshRedemption("deploy-ssh", "web-01.example.org", newSSHKey(s.t).PublicBlob(), 300)
		}, 502, "ssh CA prod"},
	}
	for _, c := range cases {
		s := newAgentScene(t)
		rec := s.redeem(c.setup(s))
		if rec.Code != c.code {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
			continue
		}
		var line struct {
			Reason string `json:"reason"`
		}
		ok(t, json.Unmarshal(s.audit.Bytes(), &line))
		if !strings.Contains(line.Reason, c.reason) {
			t.Errorf("%s: %s", c.name, line.Reason)
		}
		if len(s.svc.created) != 0 {
			t.Errorf("%s: a token was minted", c.name)
		}
	}
}

// policy replaces the scene's policy with the test policy changed by mod and refreshes it.
func (s *agentScene) policy(mod func(m map[string]any)) {
	s.t.Helper()
	s.w.Put(machineworld.APIKey("policy", agentPolicy(s.srv.URL, mod)))
	ok(s.t, s.b.RefreshPolicy(context.Background()))
}

// rsaHostLine is the authorized_keys line of the tests' RSA key (2048 bits) as a host key.
func rsaHostLine(t testing.TB) string {
	t.Helper()
	testKeys()
	k, err := crypto.ParseSSHPrivateKey(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}), nil)
	ok(t, err)
	return k.AuthorizedKey("")
}
