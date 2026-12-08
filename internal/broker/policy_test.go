package broker

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func role(p map[string]any, i int) map[string]any { return p["roles"].([]any)[i].(map[string]any) }
func issuerOf(p map[string]any, i int) map[string]any {
	return p["issuers"].([]any)[i].(map[string]any)
}
func targetOf(p map[string]any) map[string]any { return p["postgres"].([]any)[0].(map[string]any) }
func sshOf(p map[string]any) map[string]any    { return role(p, 0)["ssh"].(map[string]any) }
func pgOf(p map[string]any) map[string]any     { return role(p, 0)["postgres"].(map[string]any) }
func claimsOf(p map[string]any) map[string]any {
	return role(p, 0)["claims"].(map[string]any)
}

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy([]byte(policyJSON(nil)))
	ok(t, err)
	if p.Audience != audience || len(p.Issuers) != 2 || len(p.Roles) != 3 || len(p.Targets) != 1 || len(p.CAs) != 1 {
		t.Fatalf("%+v", p)
	}
	d := p.Roles["deploy"]
	if d.Issuer != p.Issuers[0] || d.MaxPerHour != defaultPerHour || d.Postgres.TTL != 15*time.Minute ||
		d.Postgres.ConnectionLimit != defaultConnLimit || d.SSH.TTL != 10*time.Minute || d.SSH.Type != "user" {
		t.Fatalf("%+v", d)
	}
	if tg := p.Targets["app"]; tg.Port != defaultPGPort || tg.TLS != TLSDisable || tg.MaxRoles != 3 {
		t.Fatalf("%+v", tg)
	}
	if fj := p.Issuers[1]; fj.Pinned != nil || fj.JWKSURL == "" || fj.Algorithms[0] != "RS256" ||
		fj.MaxLifetime != DefaultLifetime {
		t.Fatalf("%+v", fj)
	}
	if p.Roles["secrets-only"].MaxPerHour != 2 {
		t.Fatal("max_per_hour")
	}
	// Defaults and explicit values.
	p, err = ParsePolicy([]byte(policyJSON(func(m map[string]any) {
		tg := targetOf(m)
		tg["tls"] = "verify-full"
		tg["host"] = "db.example.org"
		tg["port"] = 6543
		tg["ca"] = "symbolon://broker/pg-ca"
		issuerOf(m, 1)["ca"] = "symbolon://broker/forgejo-ca"
		issuerOf(m, 1)["max_lifetime"] = "2h"
		sshOf(m)["type"] = "host"
		delete(sshOf(m), "source_addresses")
		delete(sshOf(m), "force_command")
		delete(sshOf(m), "extensions")
		pgOf(m)["connection_limit"] = 100
		role(m, 0)["max_per_hour"] = 10000
	})))
	ok(t, err)
	if tg := p.Targets["app"]; tg.TLS != TLSVerifyFull || tg.Port != 6543 || tg.CA == nil {
		t.Fatalf("%+v", tg)
	}
	if p.Issuers[1].CA == nil || p.Issuers[1].MaxLifetime != 2*time.Hour {
		t.Fatal("issuer ca")
	}
	if p.Roles["deploy"].SSH.Type != "host" {
		t.Fatal("host")
	}
	p, err = ParsePolicy([]byte(policyJSON(func(m map[string]any) {
		delete(targetOf(m), "tls")
		targetOf(m)["host"] = "db.example.org"
	})))
	ok(t, err)
	if p.Targets["app"].TLS != TLSVerifyFull {
		t.Fatal("default tls")
	}
}

// TestPolicyErrors: every rule of BR-8…BR-14 rejects the policy as a whole.
func TestPolicyErrors(t *testing.T) {
	long := strings.Repeat("a", 300)
	for name, mod := range map[string]func(map[string]any){
		"version":               func(m map[string]any) { m["v"] = 2 },
		"unknown member":        func(m map[string]any) { m["x"] = 1 },
		"upper-case member":     func(m map[string]any) { m["Audience"] = m["audience"]; delete(m, "audience") },
		"no audience":           func(m map[string]any) { m["audience"] = "" },
		"audience too long":     func(m map[string]any) { m["audience"] = long },
		"audience control":      func(m map[string]any) { m["audience"] = "a\nb" },
		"too many issuers":      func(m map[string]any) { m["issuers"] = repeat(issuerOf(m, 1), maxIssuers+1) },
		"issuer name":           func(m map[string]any) { issuerOf(m, 1)["name"] = "Forgejo" },
		"duplicate issuer name": func(m map[string]any) { issuerOf(m, 1)["name"] = "github" },
		"duplicate issuer": func(m map[string]any) {
			issuerOf(m, 1)["issuer"], issuerOf(m, 1)["jwks_url"] = ghIssuer, ghIssuer+"/.well-known/jwks"
		},
		"issuer name long":      func(m map[string]any) { issuerOf(m, 1)["name"] = strings.Repeat("a", 33) },
		"issuer http":           func(m map[string]any) { issuerOf(m, 1)["issuer"] = "http://forgejo.example.org" },
		"issuer no host":        func(m map[string]any) { issuerOf(m, 1)["issuer"] = "https:///x" },
		"issuer user info":      func(m map[string]any) { issuerOf(m, 1)["issuer"] = "https://u@forgejo.example.org" },
		"issuer query":          func(m map[string]any) { issuerOf(m, 1)["issuer"] = "https://forgejo.example.org?x" },
		"issuer fragment":       func(m map[string]any) { issuerOf(m, 1)["issuer"] = "https://forgejo.example.org#x" },
		"issuer not a URL":      func(m map[string]any) { issuerOf(m, 1)["issuer"] = "https://%zz" },
		"jwks_url other host":   func(m map[string]any) { issuerOf(m, 1)["jwks_url"] = "https://evil.example.org/k" },
		"jwks_url other port":   func(m map[string]any) { issuerOf(m, 1)["jwks_url"] = "https://forgejo.example.org:8443/k" },
		"jwks_url http":         func(m map[string]any) { issuerOf(m, 1)["jwks_url"] = "http://forgejo.example.org/k" },
		"no key source":         func(m map[string]any) { delete(issuerOf(m, 1), "jwks_url") },
		"both key sources":      func(m map[string]any) { issuerOf(m, 0)["jwks_url"] = ghIssuer + "/.well-known/jwks" },
		"pinned set invalid":    func(m map[string]any) { issuerOf(m, 0)["jwks"] = map[string]any{"keys": []any{}} },
		"issuer ca":             func(m map[string]any) { issuerOf(m, 1)["ca"] = "forgejo-ca" },
		"algorithm":             func(m map[string]any) { issuerOf(m, 1)["algorithms"] = []string{"HS256"} },
		"max_lifetime":          func(m map[string]any) { issuerOf(m, 1)["max_lifetime"] = "7h" },
		"max_lifetime short":    func(m map[string]any) { issuerOf(m, 1)["max_lifetime"] = "59s" },
		"max_lifetime text":     func(m map[string]any) { issuerOf(m, 1)["max_lifetime"] = "long" },
		"too many targets":      func(m map[string]any) { m["postgres"] = repeat(targetOf(m), maxTargets+1) },
		"duplicate target":      func(m map[string]any) { m["postgres"] = repeat(targetOf(m), 2) },
		"target name":           func(m map[string]any) { targetOf(m)["name"] = "-app" },
		"target host":           func(m map[string]any) { targetOf(m)["host"] = "db example" },
		"target host dash":      func(m map[string]any) { targetOf(m)["host"] = "-db.example.org" },
		"target host long":      func(m map[string]any) { targetOf(m)["host"] = strings.Repeat("a", 254) },
		"target no host":        func(m map[string]any) { targetOf(m)["host"] = "" },
		"target port":           func(m map[string]any) { targetOf(m)["port"] = 65536 },
		"target negative port":  func(m map[string]any) { targetOf(m)["port"] = -1 },
		"target database":       func(m map[string]any) { targetOf(m)["database"] = "App" },
		"target database digit": func(m map[string]any) { targetOf(m)["database"] = "1app" },
		"target database long":  func(m map[string]any) { targetOf(m)["database"] = strings.Repeat("a", 64) },
		"target owner":          func(m map[string]any) { targetOf(m)["owner"] = "app_owner" },
		"target admin":          func(m map[string]any) { targetOf(m)["admin"] = "pg-admin" },
		"target tls":            func(m map[string]any) { targetOf(m)["tls"] = "require" },
		"tls disable remote":    func(m map[string]any) { targetOf(m)["host"] = "db.example.org" },
		"target ca":             func(m map[string]any) { targetOf(m)["ca"] = "x" },
		"target max_roles":      func(m map[string]any) { targetOf(m)["max_roles"] = 1001 },
		"too many CAs":          func(m map[string]any) { m["ssh_cas"] = repeat(m["ssh_cas"].([]any)[0], maxCAs+1) },
		"duplicate CA":          func(m map[string]any) { m["ssh_cas"] = repeat(m["ssh_cas"].([]any)[0], 2) },
		"CA name":               func(m map[string]any) { m["ssh_cas"].([]any)[0].(map[string]any)["name"] = "" },
		"CA key":                func(m map[string]any) { m["ssh_cas"].([]any)[0].(map[string]any)["key"] = "k" },
		"too many roles":        func(m map[string]any) { m["roles"] = repeat(role(m, 1), maxRoles+1) },
		"duplicate role":        func(m map[string]any) { m["roles"] = repeat(role(m, 1), 2) },
		"role name":             func(m map[string]any) { role(m, 0)["name"] = "Deploy" },
		"role issuer":           func(m map[string]any) { role(m, 0)["issuer"] = "gitlab" },
		"role issues nothing":   func(m map[string]any) { delete(role(m, 1), "secrets") },
		"max_per_hour":          func(m map[string]any) { role(m, 0)["max_per_hour"] = 10001 },
		"no repository":         func(m map[string]any) { delete(claimsOf(m), "repository") },
		"repository *":          func(m map[string]any) { claimsOf(m)["repository"] = []string{"*"} },
		"repository */*":        func(m map[string]any) { claimsOf(m)["repository"] = []string{"*/*"} },
		"repository owner only": func(m map[string]any) { claimsOf(m)["repository"] = []string{"example"} },
		"repository /x":         func(m map[string]any) { claimsOf(m)["repository"] = []string{"/web"} },
		"repository ex*/x":      func(m map[string]any) { claimsOf(m)["repository"] = []string{"ex*/web"} },
		"repository owner/":     func(m map[string]any) { claimsOf(m)["repository"] = []string{"example/"} },
		"neither ref nor env":   func(m map[string]any) { delete(claimsOf(m), "ref") },
		"ref *":                 func(m map[string]any) { claimsOf(m)["ref"] = []string{"refs/heads/main", "*"} },
		"environment *": func(m map[string]any) {
			claimsOf(m)["environment"] = []string{"*"}
		},
		"registered claim":  func(m map[string]any) { claimsOf(m)["aud"] = []string{"x"} },
		"claim name":        func(m map[string]any) { claimsOf(m)["Ref"] = []string{"x"} },
		"claim name digit":  func(m map[string]any) { claimsOf(m)["1ref"] = []string{"x"} },
		"no pattern":        func(m map[string]any) { claimsOf(m)["actor"] = []string{} },
		"too many patterns": func(m map[string]any) { claimsOf(m)["actor"] = make([]string, maxPatterns+1) },
		"star inside":       func(m map[string]any) { claimsOf(m)["ref"] = []string{"refs/*/main"} },
		"pattern too long":  func(m map[string]any) { claimsOf(m)["actor"] = []string{strings.Repeat("a", 1025)} },
		"too many secrets":  func(m map[string]any) { role(m, 1)["secrets"] = repeat(secretOf("A", "x"), maxSecrets+1) },
		"env name":          func(m map[string]any) { role(m, 1)["secrets"] = []any{secretOf("api_key", "x")} },
		"reserved env":      func(m map[string]any) { role(m, 1)["secrets"] = []any{secretOf("LD_PRELOAD", "x")} },
		"duplicate env": func(m map[string]any) {
			role(m, 1)["secrets"] = repeat(secretOf("A", "symbolon://broker/API_KEY"), 2)
		},
		"secret ref":       func(m map[string]any) { role(m, 1)["secrets"] = []any{secretOf("A", "x")} },
		"secret is the CA": func(m map[string]any) { role(m, 1)["secrets"] = []any{secretOf("A", "symbolon://broker/ssh-ca")} },
		"secret is the admin": func(m map[string]any) {
			role(m, 1)["secrets"] = []any{secretOf("A", "symbolon://broker/pg-admin/username")}
		},
		"pg target":               func(m map[string]any) { pgOf(m)["target"] = "other" },
		"pg no roles":             func(m map[string]any) { pgOf(m)["roles"] = []string{} },
		"pg too many roles":       func(m map[string]any) { pgOf(m)["roles"] = make([]string, maxTemplates+1) },
		"pg role":                 func(m map[string]any) { pgOf(m)["roles"] = []string{"App"} },
		"pg role prefix":          func(m map[string]any) { pgOf(m)["roles"] = []string{RolePrefix + "x"} },
		"pg ttl":                  func(m map[string]any) { pgOf(m)["ttl"] = "13h" },
		"pg connection_limit":     func(m map[string]any) { pgOf(m)["connection_limit"] = 101 },
		"ssh CA":                  func(m map[string]any) { sshOf(m)["ca"] = "other" },
		"ssh type":                func(m map[string]any) { sshOf(m)["type"] = "both" },
		"ssh no principals":       func(m map[string]any) { sshOf(m)["principals"] = []string{} },
		"ssh too many principals": func(m map[string]any) { sshOf(m)["principals"] = repeat("p", maxPrincipals+1) },
		"ssh principal comma":     func(m map[string]any) { sshOf(m)["principals"] = []string{"a,b"} },
		"ssh principal space":     func(m map[string]any) { sshOf(m)["principals"] = []string{"a b"} },
		"ssh principal empty":     func(m map[string]any) { sshOf(m)["principals"] = []string{""} },
		"ssh principal long":      func(m map[string]any) { sshOf(m)["principals"] = []string{strings.Repeat("p", 129)} },
		"ssh ttl":                 func(m map[string]any) { sshOf(m)["ttl"] = "1s" },
		"ssh source":              func(m map[string]any) { sshOf(m)["source_addresses"] = []string{"192.0.2.1"} },
		"ssh many sources":        func(m map[string]any) { sshOf(m)["source_addresses"] = repeat("192.0.2.0/24", maxSources+1) },
		"ssh force_command":       func(m map[string]any) { sshOf(m)["force_command"] = "a\nb" },
		"ssh force_command long":  func(m map[string]any) { sshOf(m)["force_command"] = strings.Repeat("a", maxForceCommand+1) },
		"ssh agent forwarding":    func(m map[string]any) { sshOf(m)["extensions"] = []string{"permit-agent-forwarding"} },
		"host with options":       func(m map[string]any) { sshOf(m)["type"] = "host" },
		"host with extensions": func(m map[string]any) {
			sshOf(m)["type"] = "host"
			delete(sshOf(m), "source_addresses")
			delete(sshOf(m), "force_command")
		},
	} {
		_, err := ParsePolicy([]byte(policyJSON(mod)))
		if !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil || err.Error() != policyErrors[name] {
			t.Errorf("%s: %v, want %s", name, err, policyErrors[name])
		}
	}
	for name, b := range map[string]string{
		"not JSON":  "{",
		"too large": strings.Repeat(" ", MaxPolicy+1),
		"duplicate": `{"v":1,"v":1}`,
		"trailing":  `{"v":1} 1`,
	} {
		if _, err := ParsePolicy([]byte(b)); !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// policyErrors are the exact errors of the cases of TestPolicyErrors (each is rejected by its own check).
var policyErrors = map[string]string{
	"CA key":                  "broker: invalid policy: ssh CA prod: key",
	"CA name":                 "broker: invalid policy: ssh CA name \"\"",
	"algorithm":               "broker: invalid policy: issuer forgejo: algorithm \"HS256\"",
	"audience control":        "broker: invalid policy: audience must be 1…256 printable ASCII characters",
	"audience too long":       "broker: invalid policy: audience too long",
	"both key sources":        "broker: invalid policy: issuer github: both jwks and jwks_url",
	"claim name":              "broker: invalid policy: not strict JSON with known members",
	"claim name digit":        "broker: invalid policy: role deploy: claim 1ref: name",
	"duplicate CA":            "broker: invalid policy: duplicate ssh CA \"prod\"",
	"duplicate env":           "broker: invalid policy: role secrets-only: duplicate env name \"A\"",
	"duplicate issuer":        "broker: invalid policy: duplicate issuer \"https://token.actions.githubusercontent.com\"",
	"duplicate issuer name":   "broker: invalid policy: duplicate issuer name \"github\"",
	"duplicate role":          "broker: invalid policy: duplicate role \"secrets-only\"",
	"duplicate target":        "broker: invalid policy: duplicate postgres target \"app\"",
	"env name":                "broker: invalid policy: role secrets-only: env name \"api_key\" is invalid or reserved",
	"host with extensions":    "broker: invalid policy: role deploy: a host certificate has no options or extensions",
	"host with options":       "broker: invalid policy: role deploy: a host certificate has no options or extensions",
	"issuer ca":               "broker: invalid policy: issuer forgejo: ca",
	"issuer fragment":         "broker: invalid policy: issuer forgejo: fragment",
	"issuer http":             "broker: invalid policy: issuer forgejo: not https",
	"issuer name":             "broker: invalid policy: issuer name \"Forgejo\"",
	"issuer name long":        "broker: invalid policy: issuer name \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
	"issuer no host":          "broker: invalid policy: issuer forgejo: no host",
	"issuer not a URL":        "broker: invalid policy: issuer forgejo: not a URL",
	"issuer query":            "broker: invalid policy: issuer forgejo: query",
	"issuer user info":        "broker: invalid policy: issuer forgejo: user info",
	"jwks_url http":           "broker: invalid policy: issuer forgejo: jwks_url: not https",
	"jwks_url other host":     "broker: invalid policy: issuer forgejo: jwks_url is not on the issuer's host",
	"jwks_url other port":     "broker: invalid policy: issuer forgejo: jwks_url is not on the issuer's host",
	"max_lifetime":            "broker: invalid policy: issuer forgejo: max_lifetime: above 6h0m0s",
	"max_lifetime short":      "broker: invalid policy: issuer forgejo: max_lifetime: below 1m0s",
	"max_lifetime text":       "broker: invalid policy: issuer forgejo: max_lifetime: not a duration",
	"max_per_hour":            "broker: invalid policy: role deploy: max_per_hour above 10000",
	"neither ref nor env":     "broker: invalid policy: role deploy: neither ref nor environment is constrained",
	"no audience":             "broker: invalid policy: audience must be 1…256 printable ASCII characters",
	"no key source":           "broker: invalid policy: issuer forgejo: jwks_url: not https",
	"no pattern":              "broker: invalid policy: role deploy: claim actor: no pattern",
	"no repository":           "broker: invalid policy: role deploy: no repository constraint",
	"pattern too long":        "broker: invalid policy: role deploy: claim actor: pattern too long",
	"pg connection_limit":     "broker: invalid policy: role deploy: connection_limit above 100",
	"pg no roles":             "broker: invalid policy: role deploy: no template roles",
	"pg role":                 "broker: invalid policy: role deploy: template role \"App\"",
	"pg role prefix":          "broker: invalid policy: role deploy: template role \"symbolon_broker_x\" has the reserved prefix",
	"pg target":               "broker: invalid policy: role deploy: unknown postgres target \"other\"",
	"pg too many roles":       "broker: invalid policy: role deploy: more than 16 template roles",
	"pg ttl":                  "broker: invalid policy: role deploy: postgres ttl: above 12h0m0s",
	"pinned set invalid":      "broker: invalid policy: issuer github: jwks: broker: invalid key set: no usable key",
	"registered claim":        "broker: invalid policy: role deploy: claim aud: registered claim",
	"repository *":            "broker: invalid policy: role deploy: repository pattern \"*\" (owner/name or owner/*)",
	"repository */*":          "broker: invalid policy: role deploy: claim repository: * only at the end",
	"repository /x":           "broker: invalid policy: role deploy: repository pattern \"/web\" (owner/name or owner/*)",
	"repository ex*/x":        "broker: invalid policy: role deploy: claim repository: * only at the end",
	"repository owner only":   "broker: invalid policy: role deploy: repository pattern \"example\" (owner/name or owner/*)",
	"repository owner/":       "broker: invalid policy: role deploy: repository pattern \"example/\" (owner/name or owner/*)",
	"reserved env":            "broker: invalid policy: role secrets-only: env name \"LD_PRELOAD\" is invalid or reserved",
	"role issuer":             "broker: invalid policy: role deploy: unknown issuer \"gitlab\"",
	"role issues nothing":     "broker: invalid policy: role secrets-only issues nothing",
	"role name":               "broker: invalid policy: role name \"Deploy\"",
	"secret is the CA":        "broker: invalid policy: role secrets-only: secret A names a key of the broker",
	"secret is the admin":     "broker: invalid policy: role secrets-only: secret A names a key of the broker",
	"secret ref":              "broker: invalid policy: role secrets-only: secret A: reference",
	"ssh CA":                  "broker: invalid policy: role deploy: unknown ssh CA \"other\"",
	"ssh agent forwarding":    "broker: invalid policy: role deploy: extension \"permit-agent-forwarding\"",
	"ssh force_command":       "broker: invalid policy: role deploy: force_command",
	"ssh force_command long":  "broker: invalid policy: role deploy: force_command too long",
	"ssh many sources":        "broker: invalid policy: role deploy: more than 32 source addresses",
	"ssh no principals":       "broker: invalid policy: role deploy: no principals",
	"ssh principal comma":     "broker: invalid policy: role deploy: principal \"a,b\"",
	"ssh principal empty":     "broker: invalid policy: role deploy: principal \"\"",
	"ssh principal long":      "broker: invalid policy: role deploy: principal \"ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp\"",
	"ssh principal space":     "broker: invalid policy: role deploy: principal \"a b\"",
	"ssh source":              "broker: invalid policy: role deploy: source address \"192.0.2.1\"",
	"ssh too many principals": "broker: invalid policy: role deploy: more than 32 principals",
	"ssh ttl":                 "broker: invalid policy: role deploy: ssh ttl: below 1m0s",
	"ssh type":                "broker: invalid policy: role deploy: ssh type \"both\"",
	"ref *":                   "broker: invalid policy: role deploy: ref * constrains nothing",
	"environment *":           "broker: invalid policy: role deploy: environment * constrains nothing",
	"star inside":             "broker: invalid policy: role deploy: claim ref: * only at the end",
	"target admin":            "broker: invalid policy: postgres app: admin",
	"target ca":               "broker: invalid policy: postgres app: ca",
	"target database":         "broker: invalid policy: postgres app: database",
	"target database digit":   "broker: invalid policy: postgres app: database",
	"target database long":    "broker: invalid policy: postgres app: database",
	"target host":             "broker: invalid policy: postgres app: host",
	"target host dash":        "broker: invalid policy: postgres app: host",
	"target host long":        "broker: invalid policy: postgres app: host",
	"target max_roles":        "broker: invalid policy: postgres app: max_roles above 1000",
	"target name":             "broker: invalid policy: postgres target name \"-app\"",
	"target negative port":    "broker: invalid policy: postgres app: port below 1",
	"target no host":          "broker: invalid policy: postgres app: host",
	"target owner":            "broker: invalid policy: postgres app: owner was removed, a dropped user's objects are dropped (BR-25)",
	"target port":             "broker: invalid policy: postgres app: port above 65535",
	"target tls":              "broker: invalid policy: postgres app: tls \"require\"",
	"tls disable remote":      "broker: invalid policy: postgres app: tls disable needs a loopback host",
	"too many CAs":            "broker: invalid policy: more than 8 ssh CAs",
	"too many issuers":        "broker: invalid policy: more than 8 issuers",
	"too many patterns":       "broker: invalid policy: role deploy: claim actor: more than 64 patterns",
	"too many roles":          "broker: invalid policy: more than 256 roles",
	"too many secrets":        "broker: invalid policy: role secrets-only: more than 64 secrets",
	"too many targets":        "broker: invalid policy: more than 16 postgres targets",
	"unknown member":          "broker: invalid policy: not strict JSON with known members",
	"upper-case member":       "broker: invalid policy: not strict JSON with known members",
	"version":                 "broker: invalid policy: version 2",
}

func repeat(v any, n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = v
	}
	return out
}

func secretOf(env, ref string) map[string]any { return map[string]any{"env": env, "ref": ref} }

// TestPolicyMatch: claim matching of BR-14 (B2).
func TestPolicyMatch(t *testing.T) {
	p, err := ParsePolicy([]byte(policyJSON(func(m map[string]any) {
		claimsOf(m)["repository_id"] = []string{"4711"}
		claimsOf(m)["ref_protected"] = []string{"true"}
	})))
	ok(t, err)
	r := p.Roles["deploy"]
	base := func() map[string]json.RawMessage {
		c := map[string]json.RawMessage{}
		for k, v := range claims() {
			b, _ := json.Marshal(v)
			c[k] = b
		}
		c["repository_id"] = json.RawMessage(`4711`)
		c["ref_protected"] = json.RawMessage(`true`)
		return c
	}
	if !r.Match(base()) {
		t.Fatal("honest job")
	}
	for name, mod := range map[string]func(map[string]json.RawMessage){
		"other repository":        func(c map[string]json.RawMessage) { c["repository"] = json.RawMessage(`"evil/web"`) },
		"repository prefix":       func(c map[string]json.RawMessage) { c["repository"] = json.RawMessage(`"example/web2"`) },
		"other branch":            func(c map[string]json.RawMessage) { c["ref"] = json.RawMessage(`"refs/heads/dev"`) },
		"pull request":            func(c map[string]json.RawMessage) { c["ref"] = json.RawMessage(`"refs/pull/1/merge"`) },
		"missing claim":           func(c map[string]json.RawMessage) { delete(c, "ref") },
		"claim of another type":   func(c map[string]json.RawMessage) { c["ref"] = json.RawMessage(`["refs/heads/main"]`) },
		"id as another number":    func(c map[string]json.RawMessage) { c["repository_id"] = json.RawMessage(`4712`) },
		"unprotected":             func(c map[string]json.RawMessage) { c["ref_protected"] = json.RawMessage(`false`) },
		"case of the repository":  func(c map[string]json.RawMessage) { c["repository"] = json.RawMessage(`"Example/web"`) },
		"null claim":              func(c map[string]json.RawMessage) { c["ref"] = json.RawMessage(`null`) },
		"repository id as string": func(c map[string]json.RawMessage) { c["repository_id"] = json.RawMessage(`"4712"`) },
	} {
		c := base()
		mod(c)
		if r.Match(c) {
			t.Errorf("%s matched", name)
		}
	}
	// A string id matches the same digits; a wildcard pattern matches any suffix, also an empty one.
	c := base()
	c["repository_id"] = json.RawMessage(`"4711"`)
	if !r.Match(c) {
		t.Fatal("string id")
	}
	w := p.Roles["secrets-only"]
	for repo, want := range map[string]bool{"example/web": true, "example/": true, "example2/web": false, "evil/x": false} {
		c := base()
		c["repository"], _ = json.Marshal(repo)
		if w.Match(c) != want {
			t.Errorf("owner/*: %s", repo)
		}
	}
}

func TestEnvAllowed(t *testing.T) {
	for _, n := range []string{"API_KEY", "_X", "A", "PATHS", "HOMEPAGE", strings.Repeat("A", maxEnv)} {
		if !EnvAllowed(n) {
			t.Errorf("%s refused", n)
		}
	}
	for _, n := range []string{"", "1A", "a", "A-B", "PATH", "HOME", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH",
		"GIT_SSH_COMMAND", "SSH_AUTH_SOCK", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "RUNNER_TEMP", "FORGEJO_TOKEN",
		"GITEA_TOKEN", "SYMBOLON_HOME", "PGPASSWORD", "CI", "BASH_ENV", "NODE_OPTIONS", strings.Repeat("A", maxEnv+1)} {
		if EnvAllowed(n) {
			t.Errorf("%s allowed", n)
		}
	}
}

func TestParseRef(t *testing.T) {
	for s, want := range map[string]Ref{
		"symbolon://broker/policy":                   {"broker", "policy", ""},
		"symbolon://broker/pg-admin/username":        {"broker", "pg-admin", "username"},
		"symbolon://b/id:0123abcd":                   {"b", "id:0123abcd", ""},
		"symbolon://b/id:" + strings.Repeat("a", 32): {"b", "id:" + strings.Repeat("a", 32), ""},
	} {
		r, err := ParseRef(s)
		if err != nil || r != want || r.String() != s {
			t.Errorf("%s: %+v %v", s, r, err)
		}
	}
	for _, s := range []string{"", "broker/policy", "symbolon://broker", "symbolon://broker/a/b/c", "symbolon:///x",
		"symbolon://-b/x", "symbolon://b/-x", "symbolon://b/x/", "symbolon://b/x y", "symbolon://b/id:0123abc",
		"symbolon://b/id:0123ABCD", "symbolon://b/id:" + strings.Repeat("a", 33), "symbolon://" + strings.Repeat("a", 129) + "/x",
		"symbolon://b/x/" + strings.Repeat("f", 129), strings.Repeat("s", MaxRef+1)} {
		if _, err := ParseRef(s); !errors.Is(err, ErrRef) {
			t.Errorf("%q: %v", s, err)
		}
	}
	a, _ := ParseRef("symbolon://b/x/f")
	b, _ := ParseRef("symbolon://b/x")
	c, _ := ParseRef("symbolon://c/x")
	if !a.SameItem(b) || a.SameItem(c) {
		t.Fatal("SameItem")
	}
}

func TestIdentifiers(t *testing.T) {
	for s, want := range map[string]bool{"app_rw": true, "_x": true, "a1": true, "1a": false, "A": false, "": false,
		strings.Repeat("a", 63): true, strings.Repeat("a", 64): false, "a-b": false} {
		if Identifier(s) != want {
			t.Errorf("Identifier(%q)", s)
		}
	}
	for s, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, "db.example.org": false,
		"192.0.2.1": false} {
		if Loopback(s) != want {
			t.Errorf("Loopback(%q)", s)
		}
	}
	for s, want := range map[string]bool{"db.example.org": true, "192.0.2.1": true, "2001:db8::1": true, "": false,
		"-x": false, "a_b": false} {
		if hostName(s) != want {
			t.Errorf("hostName(%q)", s)
		}
	}
}
