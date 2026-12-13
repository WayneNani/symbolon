package broker

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
)

const svcURL = "https://git.example.org"

// TestParseAgentRoles: the agent roles of BR-38 with their defaults and explicit values.
func TestParseAgentRoles(t *testing.T) {
	p, err := ParsePolicy([]byte(agentPolicy(svcURL, nil)))
	ok(t, err)
	if len(p.AgentRoles) != 4 {
		t.Fatal(p.AgentRoles)
	}
	x := p.AgentRoles["deploy-ssh"]
	if x.TTL != 20*time.Minute || x.SSH.TTL != x.TTL || x.SSH.CA.Name != "prod" || x.SSH.Type != crypto.SSHCertUser ||
		x.SSH.Principals[0] != "deploy" || x.SSH.ForceCommand != "timeout 600 /usr/bin/deploy" || len(x.SSH.Hosts) != 2 ||
		len(x.SSH.Hosts["web-01.example.org"]) != 2 || x.SSH.Hosts["web-01.example.org"][0].CA ||
		string(x.SSH.Hosts["web-01.example.org"][1].Key) != string(sshHostKey(1).PublicBlob()) ||
		!x.SSH.Hosts["web-02.example.org:2222"][0].CA || x.credentials() != nil {
		t.Fatalf("%+v", x.SSH)
	}
	f := p.AgentRoles["forgejo-ci"]
	if f.TTL != 10*time.Minute || f.MaxPerHour != 3 || f.GitHub != nil || f.OAuth2 != nil ||
		f.Forgejo.URL != svcURL || f.Forgejo.User != "agent-bot" || f.Forgejo.Password.Item != "agent-bot" ||
		f.Forgejo.Scopes[0] != "read:repository" || f.Forgejo.CA.Item != "svc-ca" {
		t.Fatalf("%+v", f)
	}
	g := p.AgentRoles["gh"]
	if g.TTL != DefaultAgentTTL || g.MaxPerHour != defaultAgentPerHr || g.GitHub.AppID != 1 ||
		g.GitHub.InstallationID != 7 || g.GitHub.Key.Item != "gh-key" || g.GitHub.Repositories[0] != "web" ||
		g.GitHub.Permissions["issues"] != "write" || g.GitHub.API != svcURL {
		t.Fatalf("%+v", g)
	}
	o := p.AgentRoles["idp"]
	if o.TTL != time.Hour || o.OAuth2.TokenURL != svcURL+"/token" || o.OAuth2.ClientID != "agent" ||
		o.OAuth2.ClientSecret.Item != "idp-secret" || o.OAuth2.Scopes[0] != "api.read" || o.OAuth2.Audience != "api" ||
		o.OAuth2.CA.Item != "svc-ca" {
		t.Fatalf("%+v", o)
	}
	// Without agent_roles, and with the optional members left out.
	p, err = ParsePolicy([]byte(policyJSON(nil)))
	ok(t, err)
	if len(p.AgentRoles) != 0 {
		t.Fatal("agent roles")
	}
	p, err = ParsePolicy([]byte(agentPolicy(svcURL, func(m map[string]any) {
		delete(adapterOf(m, 0, "forgejo"), "ca")
		delete(adapterOf(m, 1, "github_app"), "repositories")
		delete(adapterOf(m, 1, "github_app"), "permissions")
		for _, k := range []string{"ca", "scopes", "audience"} {
			delete(adapterOf(m, 2, "oauth2"), k)
		}
	})))
	ok(t, err)
	if p.AgentRoles["forgejo-ci"].Forgejo.CA != nil || p.AgentRoles["idp"].OAuth2.CA != nil ||
		len(p.AgentRoles["gh"].GitHub.Repositories) != 0 || p.AgentRoles["idp"].OAuth2.Audience != "" {
		t.Fatal("optional members")
	}
	// The boundaries: every upper limit at once, and the loopback hosts of plain HTTP for Forgejo.
	_, err = ParsePolicy(mustJSON(maximalAgents()))
	ok(t, err)
	for _, u := range []string{"http://127.0.0.1:3000", "http://[::1]:3000", "http://localhost", "https://a/b"} {
		p, err := ParsePolicy([]byte(agentPolicy(svcURL, func(m map[string]any) {
			adapterOf(m, 0, "forgejo")["url"] = u
		})))
		ok(t, err)
		if p.AgentRoles["forgejo-ci"].Forgejo.URL != u {
			t.Fatal(u)
		}
	}
	_, err = ParsePolicy([]byte(agentPolicy(svcURL, func(m map[string]any) {
		adapterOf(m, 2, "oauth2")["token_url"] = "https://idp.example.org/application/o/token/"
		agentRolesOf(m, 0)["ttl"] = "1m"
	})))
	ok(t, err)
}

// maximalAgents returns a policy with every agent-role member at its upper limit (BR-38).
func maximalAgents() map[string]any {
	var p map[string]any
	_ = json.Unmarshal([]byte(agentPolicy(svcURL, nil)), &p)
	f, g, o := agentRolesOf(p, 0), agentRolesOf(p, 1), agentRolesOf(p, 2)
	f["max_per_hour"], f["ttl"] = maxPerHour, "1h"
	fj := f["forgejo"].(map[string]any)
	fj["user"] = strings.Repeat("u", maxForgejoUser)
	scopes := []string{}
	for i := range maxForgejoScopes {
		scopes = append(scopes, strings.Repeat("a", maxScope-1)+string(rune('a'+i)))
	}
	fj["scopes"] = scopes
	gh := g["github_app"].(map[string]any)
	repos, perms := []string{}, map[string]any{}
	for i := range maxRepositories {
		repos = append(repos, fmt.Sprintf("%s%03d", strings.Repeat("R", maxRepository-3), i))
	}
	for i := range maxPermissions {
		perms[strings.Repeat("p", maxPermission-2)+string(rune('a'+i/26))+string(rune('a'+i%26))] = "admin"
	}
	gh["repositories"], gh["permissions"], gh["app_id"], gh["installation_id"] = repos, perms, 123456, 1
	oa := o["oauth2"].(map[string]any)
	oa["client_id"], oa["audience"] = strings.Repeat("c", maxClientID), strings.Repeat("a", maxOAuthAudience)
	oscopes := []string{}
	for i := range maxOAuthScopes {
		oscopes = append(oscopes, strings.Repeat("~", maxOAuthScope-1)+string("abcdefghijklmnopqrstuvwxyzABCDEF"[i]))
	}
	oa["scopes"] = oscopes
	x := agentRolesOf(p, 3)
	xs := x["ssh"].(map[string]any)
	var principals, sources []string
	for i := range maxPrincipals {
		principals = append(principals, fmt.Sprintf("%s%02d", strings.Repeat("p", maxPrincipal-2), i))
		sources = append(sources, fmt.Sprintf("2001:db8:%x::/48", i))
	}
	var hosts []any
	for i := range maxSSHHosts {
		keys := []string{sshHostLine(0)}
		if i == 0 {
			keys = repeatStrings(sshHostLine(1), agent.MaxSSHHostKeys)
		}
		hosts = append(hosts, map[string]any{"name": fmt.Sprintf("h%02d.example.org", i), "keys": keys})
	}
	xs["principals"], xs["source_addresses"], xs["hosts"] = principals, sources, hosts
	xs["force_command"], xs["extensions"] = strings.Repeat("c", maxForceCommand), sshExtensions
	roles := []any{f, g, o, x}
	for i := len(roles); i < maxAgentRoles; i++ {
		r := map[string]any{"name": fmt.Sprintf("r%02d", i), "oauth2": map[string]any{"token_url": svcURL,
			"client_id": "c", "client_secret": "symbolon://broker/s"}}
		roles = append(roles, r)
	}
	p["agent_roles"] = roles
	return p
}

// TestAgentPolicyErrors: every rule of BR-38 rejects the policy with the role and the member in the reason.
func TestAgentPolicyErrors(t *testing.T) {
	for name, c := range map[string]struct {
		mod  func(m map[string]any)
		want string
	}{
		"more than 64": {func(m map[string]any) {
			m["agent_roles"] = append(maximalAgents()["agent_roles"].([]any), map[string]any{"name": "x"})
		}, "more than 64 agent roles"},
		"duplicate": {func(m map[string]any) { agentRolesOf(m, 1)["name"] = "forgejo-ci" },
			`duplicate agent role "forgejo-ci"`},
		"name": {func(m map[string]any) { agentRolesOf(m, 0)["name"] = "-x" }, `agent role name "-x"`},
		"name long": {func(m map[string]any) { agentRolesOf(m, 0)["name"] = strings.Repeat("a", 64) },
			`agent role name "` + strings.Repeat("a", 64) + `"`},
		"ttl short": {func(m map[string]any) { agentRolesOf(m, 0)["ttl"] = "59s" },
			"agent role forgejo-ci: ttl: below 1m0s"},
		"ttl long": {func(m map[string]any) { agentRolesOf(m, 0)["ttl"] = "61m" },
			"agent role forgejo-ci: ttl: above 1h0m0s"},
		"ttl text": {func(m map[string]any) { agentRolesOf(m, 0)["ttl"] = "soon" },
			"agent role forgejo-ci: ttl: not a duration"},
		"per hour": {func(m map[string]any) { agentRolesOf(m, 0)["max_per_hour"] = maxPerHour + 1 },
			"agent role forgejo-ci: max_per_hour above 10000"},
		"per hour negative": {func(m map[string]any) { agentRolesOf(m, 0)["max_per_hour"] = -1 },
			"agent role forgejo-ci: max_per_hour below 1"},
		"no adapter": {func(m map[string]any) { delete(agentRolesOf(m, 0), "forgejo") },
			"agent role forgejo-ci needs exactly one of forgejo, github_app, oauth2, ssh"},
		"null adapter": {func(m map[string]any) { agentRolesOf(m, 0)["forgejo"] = nil },
			"agent role forgejo-ci needs exactly one of forgejo, github_app, oauth2, ssh"},
		"two adapters": {func(m map[string]any) { agentRolesOf(m, 1)["oauth2"] = adapterOf(m, 2, "oauth2") },
			"agent role gh needs exactly one of forgejo, github_app, oauth2, ssh"},
		"forgejo and oauth2": {func(m map[string]any) { agentRolesOf(m, 0)["oauth2"] = adapterOf(m, 2, "oauth2") },
			"agent role forgejo-ci needs exactly one of forgejo, github_app, oauth2, ssh"},
		"forgejo and github": {func(m map[string]any) {
			agentRolesOf(m, 0)["github_app"] = adapterOf(m, 1, "github_app")
		}, "agent role forgejo-ci needs exactly one of forgejo, github_app, oauth2, ssh"},
		"unknown member": {func(m map[string]any) { agentRolesOf(m, 0)["x"] = 1 }, "not strict JSON with known members"},
		"unknown adapter member": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["token"] = "x" },
			"not strict JSON with known members"},
		"app_id fraction": {func(m map[string]any) { adapterOf(m, 1, "github_app")["app_id"] = 1.5 },
			"not strict JSON with known members"},
		// Forgejo.
		"forgejo http": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["url"] = "http://git.example.org" },
			"agent role forgejo-ci: forgejo url: http only on a loopback host"},
		"forgejo scheme": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["url"] = "ftp://git.example.org" },
			"agent role forgejo-ci: forgejo url: not https"},
		"forgejo slash": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["url"] = svcURL + "/" },
			"agent role forgejo-ci: forgejo url: trailing slash"},
		"forgejo http slash": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["url"] = "http://127.0.0.1/" },
			"agent role forgejo-ci: forgejo url: trailing slash"},
		"forgejo query": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["url"] = svcURL + "?a" },
			"agent role forgejo-ci: forgejo url: query"},
		"forgejo user info": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["url"] = "http://u@127.0.0.1" },
			"agent role forgejo-ci: forgejo url: user info"},
		"forgejo no host": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["url"] = "https://" },
			"agent role forgejo-ci: forgejo url: no host"},
		"forgejo user empty": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["user"] = "" },
			"agent role forgejo-ci: forgejo user"},
		"forgejo user colon": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["user"] = "a:b" },
			"agent role forgejo-ci: forgejo user"},
		"forgejo user long": {func(m map[string]any) {
			adapterOf(m, 0, "forgejo")["user"] = strings.Repeat("u", maxForgejoUser+1)
		}, "agent role forgejo-ci: forgejo user"},
		"forgejo user control": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["user"] = "a\tb" },
			"agent role forgejo-ci: forgejo user"},
		"forgejo password": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["password"] = "bot-pw" },
			"agent role forgejo-ci: forgejo password"},
		"forgejo no scopes": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["scopes"] = []string{} },
			"agent role forgejo-ci: no forgejo scopes"},
		"forgejo scopes": {func(m map[string]any) {
			adapterOf(m, 0, "forgejo")["scopes"] = repeatStrings("read:issue", maxForgejoScopes+1)
		}, "agent role forgejo-ci: more than 16 forgejo scopes"},
		"forgejo scope": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["scopes"] = []string{"Read"} },
			`agent role forgejo-ci: forgejo scope "Read"`},
		"forgejo scope empty": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["scopes"] = []string{""} },
			`agent role forgejo-ci: forgejo scope ""`},
		"forgejo scope long": {func(m map[string]any) {
			adapterOf(m, 0, "forgejo")["scopes"] = []string{strings.Repeat("a", maxScope+1)}
		}, `agent role forgejo-ci: forgejo scope "` + strings.Repeat("a", maxScope+1) + `"`},
		"forgejo ca": {func(m map[string]any) { adapterOf(m, 0, "forgejo")["ca"] = "ca.pem" },
			"agent role forgejo-ci: forgejo ca"},
		// GitHub App.
		"github http": {func(m map[string]any) { adapterOf(m, 1, "github_app")["api"] = "http://127.0.0.1" },
			"agent role gh: github api: not https"},
		"github slash": {func(m map[string]any) { adapterOf(m, 1, "github_app")["api"] = "https://api.github.com/" },
			"agent role gh: github api: trailing slash"},
		"github fragment": {func(m map[string]any) { adapterOf(m, 1, "github_app")["api"] = svcURL + "#x" },
			"agent role gh: github api: fragment"},
		"app_id": {func(m map[string]any) { adapterOf(m, 1, "github_app")["app_id"] = 0 },
			"agent role gh: github app_id"},
		"app_id negative": {func(m map[string]any) { adapterOf(m, 1, "github_app")["app_id"] = -1 },
			"agent role gh: github app_id"},
		"installation_id": {func(m map[string]any) { delete(adapterOf(m, 1, "github_app"), "installation_id") },
			"agent role gh: github installation_id"},
		"github key": {func(m map[string]any) { adapterOf(m, 1, "github_app")["key"] = "" },
			"agent role gh: github key"},
		"repositories": {func(m map[string]any) {
			adapterOf(m, 1, "github_app")["repositories"] = repeatStrings("web", maxRepositories+1)
		}, "agent role gh: more than 100 github repositories"},
		"repository slash": {func(m map[string]any) {
			adapterOf(m, 1, "github_app")["repositories"] = []string{"example/web"}
		}, `agent role gh: github repository "example/web"`},
		"repository empty": {func(m map[string]any) { adapterOf(m, 1, "github_app")["repositories"] = []string{""} },
			`agent role gh: github repository ""`},
		"repository long": {func(m map[string]any) {
			adapterOf(m, 1, "github_app")["repositories"] = []string{strings.Repeat("r", maxRepository+1)}
		}, `agent role gh: github repository "` + strings.Repeat("r", maxRepository+1) + `"`},
		"permissions": {func(m map[string]any) {
			adapterOf(m, 1, "github_app")["permissions"] = maximalAgents()["agent_roles"].([]any)[1].(map[string]any)["github_app"].(map[string]any)["permissions"]
			adapterOf(m, 1, "github_app")["permissions"].(map[string]any)["zz"] = "read"
		}, "agent role gh: more than 64 github permissions"},
		"permission name": {func(m map[string]any) {
			adapterOf(m, 1, "github_app")["permissions"] = map[string]any{"issues2": "read"}
		}, `agent role gh: github permission "issues2"`},
		"permission long": {func(m map[string]any) {
			adapterOf(m, 1, "github_app")["permissions"] = map[string]any{strings.Repeat("p", maxPermission+1): "read"}
		}, `agent role gh: github permission "` + strings.Repeat("p", maxPermission+1) + `"`},
		"permission level": {func(m map[string]any) {
			adapterOf(m, 1, "github_app")["permissions"] = map[string]any{"issues": "none"}
		}, `agent role gh: github permission issues: level "none"`},
		// OAuth 2.0.
		"oauth2 http": {func(m map[string]any) { adapterOf(m, 2, "oauth2")["token_url"] = "http://127.0.0.1/t" },
			"agent role idp: oauth2 token_url: not https"},
		"oauth2 query": {func(m map[string]any) { adapterOf(m, 2, "oauth2")["token_url"] = svcURL + "/t?x" },
			"agent role idp: oauth2 token_url: query"},
		"client_id": {func(m map[string]any) { adapterOf(m, 2, "oauth2")["client_id"] = "" },
			"agent role idp: oauth2 client_id"},
		"client_id long": {func(m map[string]any) {
			adapterOf(m, 2, "oauth2")["client_id"] = strings.Repeat("c", maxClientID+1)
		}, "agent role idp: oauth2 client_id"},
		"client_secret": {func(m map[string]any) { adapterOf(m, 2, "oauth2")["client_secret"] = "s3cret" },
			"agent role idp: oauth2 client_secret"},
		"oauth2 scopes": {func(m map[string]any) {
			adapterOf(m, 2, "oauth2")["scopes"] = repeatStrings("a", maxOAuthScopes+1)
		}, "agent role idp: more than 32 oauth2 scopes"},
		"oauth2 scope space": {func(m map[string]any) { adapterOf(m, 2, "oauth2")["scopes"] = []string{"a b"} },
			`agent role idp: oauth2 scope "a b"`},
		"oauth2 scope quote": {func(m map[string]any) { adapterOf(m, 2, "oauth2")["scopes"] = []string{`a"`} },
			`agent role idp: oauth2 scope "a\""`},
		"oauth2 scope long": {func(m map[string]any) {
			adapterOf(m, 2, "oauth2")["scopes"] = []string{strings.Repeat("s", maxOAuthScope+1)}
		}, `agent role idp: oauth2 scope "` + strings.Repeat("s", maxOAuthScope+1) + `"`},
		"audience long": {func(m map[string]any) {
			adapterOf(m, 2, "oauth2")["audience"] = strings.Repeat("a", maxOAuthAudience+1)
		}, "agent role idp: oauth2 audience"},
		"audience control": {func(m map[string]any) { adapterOf(m, 2, "oauth2")["audience"] = "a\nb" },
			"agent role idp: oauth2 audience"},
		"oauth2 ca": {func(m map[string]any) { adapterOf(m, 2, "oauth2")["ca"] = "symbolon://" },
			"agent role idp: oauth2 ca"},
		// ssh (BR-38 with the rules of BR-13 for a user certificate).
		"ssh ca": {func(m map[string]any) { adapterOf(m, 3, "ssh")["ca"] = "staging" },
			`agent role deploy-ssh: unknown ssh CA "staging"`},
		"ssh no principals": {func(m map[string]any) { adapterOf(m, 3, "ssh")["principals"] = []string{} },
			"role deploy-ssh: no principals"},
		"ssh principal": {func(m map[string]any) { adapterOf(m, 3, "ssh")["principals"] = []string{"a,b"} },
			`role deploy-ssh: principal "a,b"`},
		"ssh agent forwarding": {func(m map[string]any) {
			adapterOf(m, 3, "ssh")["extensions"] = []string{"permit-agent-forwarding"}
		}, `role deploy-ssh: extension "permit-agent-forwarding"`},
		"ssh x11 forwarding": {func(m map[string]any) {
			adapterOf(m, 3, "ssh")["extensions"] = []string{"permit-X11-forwarding"}
		}, `role deploy-ssh: extension "permit-X11-forwarding"`},
		"ssh source address": {func(m map[string]any) { adapterOf(m, 3, "ssh")["source_addresses"] = []string{"x"} },
			`role deploy-ssh: source address "x"`},
		"ssh force command": {func(m map[string]any) { adapterOf(m, 3, "ssh")["force_command"] = "a\nb" },
			"role deploy-ssh: force_command"},
		"ssh type": {func(m map[string]any) { adapterOf(m, 3, "ssh")["type"] = "host" },
			"not strict JSON with known members"},
		"ssh ttl member": {func(m map[string]any) { adapterOf(m, 3, "ssh")["ttl"] = "5m" },
			"not strict JSON with known members"},
		"ssh no hosts": {func(m map[string]any) { adapterOf(m, 3, "ssh")["hosts"] = []any{} },
			"agent role deploy-ssh: no ssh hosts"},
		"ssh hosts": {func(m map[string]any) {
			xs := maximalAgents()["agent_roles"].([]any)[3].(map[string]any)["ssh"].(map[string]any)
			adapterOf(m, 3, "ssh")["hosts"] = append(xs["hosts"].([]any), map[string]any{"name": "x.example.org",
				"keys": []string{sshHostLine(0)}})
		}, "agent role deploy-ssh: more than 64 ssh hosts"},
		"ssh host name": {func(m map[string]any) { sshHostOf(m, 0)["name"] = "Web-01.example.org" },
			`agent role deploy-ssh: ssh host name "Web-01.example.org"`},
		"ssh host 443": {func(m map[string]any) { sshHostOf(m, 0)["name"] = "web-01.example.org:443" },
			`agent role deploy-ssh: ssh host name "web-01.example.org:443"`},
		"ssh host no keys": {func(m map[string]any) { sshHostOf(m, 0)["keys"] = []string{} },
			"agent role deploy-ssh: ssh host web-01.example.org has no keys"},
		"ssh host keys": {func(m map[string]any) {
			sshHostOf(m, 0)["keys"] = repeatStrings(sshHostLine(0), agent.MaxSSHHostKeys+1)
		}, "agent role deploy-ssh: ssh host web-01.example.org has more than 8 keys"},
		"ssh host key": {func(m map[string]any) { sshHostOf(m, 0)["keys"] = []string{"ssh-ed25519 AAAA"} },
			"agent role deploy-ssh: ssh host web-01.example.org: a key is no authorized_keys line of an allowed type"},
		"ssh host key options": {func(m map[string]any) {
			sshHostOf(m, 0)["keys"] = []string{`from="192.0.2.1" ` + sshHostLine(0)}
		}, "agent role deploy-ssh: ssh host web-01.example.org: a key is no authorized_keys line of an allowed type"},
		"ssh duplicate host": {func(m map[string]any) { sshHostOf(m, 1)["name"] = "web-01.example.org" },
			`agent role deploy-ssh: duplicate ssh host "web-01.example.org"`},
		"ssh host member": {func(m map[string]any) { sshHostOf(m, 0)["port"] = 22 },
			"not strict JSON with known members"},
		"ssh and oauth2": {func(m map[string]any) { agentRolesOf(m, 3)["oauth2"] = adapterOf(m, 2, "oauth2") },
			"agent role deploy-ssh needs exactly one of forgejo, github_app, oauth2, ssh"},
		"static secret names the ssh CA": {func(m map[string]any) {
			role(m, 1)["secrets"] = []any{secretOf("X", "symbolon://broker/ssh-ca")}
		}, "role secrets-only: secret X names a key of the broker"},
		// The credentials are the broker's own keys (BR-38, BR-13).
		"static secret names the bot password": {func(m map[string]any) {
			role(m, 1)["secrets"] = []any{secretOf("X", "symbolon://broker/agent-bot/username")}
		}, "role secrets-only: secret X names a key of the broker"},
		"static secret names the app key": {func(m map[string]any) {
			role(m, 1)["secrets"] = []any{secretOf("X", "symbolon://broker/gh-key")}
		}, "role secrets-only: secret X names a key of the broker"},
		"static secret names the client secret": {func(m map[string]any) {
			role(m, 1)["secrets"] = []any{secretOf("X", "symbolon://broker/idp-secret")}
		}, "role secrets-only: secret X names a key of the broker"},
	} {
		_, err := ParsePolicy([]byte(agentPolicy(svcURL, c.mod)))
		if err == nil || err.Error() != ErrPolicy.Error()+": "+c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// sshHostOf returns host i of the ssh agent role.
func sshHostOf(m map[string]any, i int) map[string]any {
	return adapterOf(m, 3, "ssh")["hosts"].([]any)[i].(map[string]any)
}

func repeatStrings(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}
