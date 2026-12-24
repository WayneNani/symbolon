package broker

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/machine"
)

// Limits of the policy (BR-8…BR-14).
const (
	MaxPolicy         = 64 << 10
	maxIssuers        = 8
	maxTargets        = 16
	maxCAs            = 8
	maxRoles          = 256
	maxSecrets        = 64
	maxTemplates      = 16
	maxPrincipals     = 32
	maxPrincipal      = 128
	maxSources        = 32
	maxForceCommand   = 1024
	maxPatterns       = 64
	maxAudience       = 256
	maxEnv            = 128
	maxIdentifier     = 63
	DefaultLifetime   = time.Hour
	MaxLifetime       = 6 * time.Hour
	DefaultPGTTL      = 15 * time.Minute
	DefaultSSHTTL     = 10 * time.Minute
	MaxCredentialTTL  = 12 * time.Hour
	minDuration       = time.Minute
	defaultMaxRoles   = 20
	maxMaxRoles       = 1000
	defaultConnLimit  = 5
	maxConnLimit      = 100
	defaultPerHour    = 120
	maxPerHour        = 10000
	defaultPGPort     = 5432
	TLSVerifyFull     = "verify-full"
	TLSDisable        = "disable"
	issuerNameMax     = 32
	roleNameMax       = 63
	identStart        = "abcdefghijklmnopqrstuvwxyz_"
	identAlphabet     = "abcdefghijklmnopqrstuvwxyz0123456789_"
	slugAlphabet      = "abcdefghijklmnopqrstuvwxyz0123456789-"
	slugStart         = "abcdefghijklmnopqrstuvwxyz0123456789"
	envStart          = "ABCDEFGHIJKLMNOPQRSTUVWXYZ_"
	printableAlphabet = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
)

// registeredClaims may not appear in a matcher (BR-14).
var registeredClaims = []string{"iss", "aud", "exp", "nbf", "iat", "jti"}

// sshExtensions are the extensions a role may grant (BR-13).
var sshExtensions = []string{"permit-pty", "permit-port-forwarding", "permit-user-rc"}

// reservedEnv and reservedEnvPrefixes are the environment names no secret may use (BR-37).
var (
	reservedEnv = []string{"PATH", "HOME", "SHELL", "IFS", "ENV", "BASH_ENV", "NODE_OPTIONS", "RUBYOPT",
		"JAVA_TOOL_OPTIONS", "CI"}
	reservedEnvPrefixes = []string{"LD_", "DYLD_", "PYTHON", "PERL5", "GIT_", "SSH_", "GITHUB_", "ACTIONS_",
		"RUNNER_", "FORGEJO_", "GITEA_", "SYMBOLON_", "PG"}
)

// EnvAllowed reports whether name may carry a secret in a job's environment (BR-13, BR-37): [A-Z_][A-Z0-9_]{0,127}
// and not reserved.
func EnvAllowed(name string) bool {
	if len(name) > maxEnv {
		return false
	}
	if !inAlphabet(name, upperAlphabet) {
		return false
	}
	if strings.IndexByte(envStart, name[0]) < 0 {
		return false
	}
	if contains(reservedEnv, name) {
		return false
	}
	for _, p := range reservedEnvPrefixes {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

// Policy is a validated policy (BR-8…BR-14).
type Policy struct {
	Audience string
	Issuers  []*Issuer
	Targets  map[string]*PGTarget
	CAs      map[string]*SSHCA
	Roles    map[string]*Role
	// AgentRoles are the roles of tokens for AI agents (BR-38).
	AgentRoles map[string]*AgentRole
	// Hash is SHA-256 of the policy text (it names the revision in logs).
	Hash [32]byte
}

// Issuer is a configured OIDC issuer (BR-10).
type Issuer struct {
	Name        string
	URL         string
	JWKSURL     string
	Pinned      *KeySet
	CA          *machine.Ref
	Algorithms  []string
	MaxLifetime time.Duration
	// CAPEM is the resolved PEM bundle of CA (filled when the policy is applied).
	CAPEM []byte
}

// cacheKey identifies a fetched key set across policy revisions.
func (i *Issuer) cacheKey() string {
	return i.Name + "\x00" + i.JWKSURL + "\x00" + string(i.CAPEM)
}

// PGTarget is a Postgres server of dynamic users (BR-11).
type PGTarget struct {
	Name     string
	Host     string
	Port     int
	Database string
	Admin    machine.Ref
	TLS      string
	CA       *machine.Ref
	MaxRoles int
}

// SSHCA is a CA key of SSH certificates (BR-12).
type SSHCA struct {
	Name string
	Key  machine.Ref
}

// Role is one role of the policy (BR-13).
type Role struct {
	Name       string
	Issuer     *Issuer
	Claims     map[string][]string
	Secrets    []SecretSpec
	Postgres   *PGSpec
	SSH        *SSHSpec
	MaxPerHour int
}

// SecretSpec is a static secret of a role.
type SecretSpec struct {
	Env string
	Ref machine.Ref
}

// PGSpec is the dynamic Postgres user of a role.
type PGSpec struct {
	Target          *PGTarget
	Roles           []string
	TTL             time.Duration
	ConnectionLimit int
}

// SSHSpec is the SSH certificate of a role.
type SSHSpec struct {
	CA              *SSHCA
	Type            string
	Principals      []string
	TTL             time.Duration
	SourceAddresses []string
	ForceCommand    string
	Extensions      []string
}

type rawPolicy struct {
	V        int         `json:"v"`
	Audience string      `json:"audience"`
	Issuers  []rawIssuer `json:"issuers"`
	Postgres []rawTarget `json:"postgres"`
	SSHCAs   []rawCA     `json:"ssh_cas"`
	Roles    []rawRole   `json:"roles"`
	// AgentRoles is optional (BR-8, BR-38).
	AgentRoles []rawAgentRole `json:"agent_roles"`
}

type rawIssuer struct {
	Name        string          `json:"name"`
	Issuer      string          `json:"issuer"`
	JWKSURL     string          `json:"jwks_url"`
	JWKS        json.RawMessage `json:"jwks"`
	CA          string          `json:"ca"`
	Algorithms  []string        `json:"algorithms"`
	MaxLifetime string          `json:"max_lifetime"`
}

type rawTarget struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Database string `json:"database"`
	Admin    string `json:"admin"`
	TLS      string `json:"tls"`
	CA       string `json:"ca"`
	MaxRoles int    `json:"max_roles"`
	// Owner was the role that received a dropped user's objects; it is refused with a reason (BR-25).
	Owner *string `json:"owner"`
}

type rawCA struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type rawRole struct {
	Name       string              `json:"name"`
	Issuer     string              `json:"issuer"`
	Claims     map[string][]string `json:"claims"`
	Secrets    []rawSecret         `json:"secrets"`
	Postgres   *rawRolePG          `json:"postgres"`
	SSH        *rawRoleSSH         `json:"ssh"`
	MaxPerHour int                 `json:"max_per_hour"`
}

type rawSecret struct {
	Env string `json:"env"`
	Ref string `json:"ref"`
}

type rawRolePG struct {
	Target          string   `json:"target"`
	Roles           []string `json:"roles"`
	TTL             string   `json:"ttl"`
	ConnectionLimit int      `json:"connection_limit"`
}

type rawRoleSSH struct {
	CA              string   `json:"ca"`
	Type            string   `json:"type"`
	Principals      []string `json:"principals"`
	TTL             string   `json:"ttl"`
	SourceAddresses []string `json:"source_addresses"`
	ForceCommand    string   `json:"force_command"`
	Extensions      []string `json:"extensions"`
}

// policyError wraps ErrPolicy with a reason (never secret material: the policy holds none).
func policyError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrPolicy}, args...)...)
}

// ParsePolicy parses and validates a policy (BR-8…BR-14). Every violation is ErrPolicy with a reason.
func ParsePolicy(b []byte) (*Policy, error) {
	if len(b) > MaxPolicy {
		return nil, policyError("larger than %d bytes", MaxPolicy)
	}
	var raw rawPolicy
	if err := decodeStrict(b, &raw); err != nil {
		return nil, policyError("not strict JSON with known members")
	}
	if raw.V != 1 {
		return nil, policyError("version %d", raw.V)
	}
	if err := checkAudience(raw.Audience); err != nil {
		return nil, err
	}
	p := &Policy{Audience: raw.Audience, Targets: map[string]*PGTarget{}, CAs: map[string]*SSHCA{},
		Roles: map[string]*Role{}, AgentRoles: map[string]*AgentRole{}, Hash: sha256.Sum256(b)}
	if err := p.issuers(raw.Issuers); err != nil {
		return nil, err
	}
	if err := p.targets(raw.Postgres); err != nil {
		return nil, err
	}
	if err := p.cas(raw.SSHCAs); err != nil {
		return nil, err
	}
	if err := p.agentRoles(raw.AgentRoles); err != nil { // before the roles: their credentials are own keys
		return nil, err
	}
	if err := p.roles(raw.Roles); err != nil {
		return nil, err
	}
	return p, nil
}

func checkAudience(a string) error {
	if len(a) > maxAudience {
		return policyError("audience too long")
	}
	if !inAlphabet(a, printableAlphabet) {
		return policyError("audience must be 1…256 printable ASCII characters")
	}
	return nil
}

func (p *Policy) issuers(list []rawIssuer) error {
	if len(list) > maxIssuers {
		return policyError("more than %d issuers", maxIssuers)
	}
	for _, r := range list {
		i, err := issuer(r)
		if err != nil {
			return err
		}
		for _, o := range p.Issuers {
			if o.Name == i.Name {
				return policyError("duplicate issuer name %q", i.Name)
			}
			if o.URL == i.URL {
				return policyError("duplicate issuer %q", i.URL)
			}
		}
		p.Issuers = append(p.Issuers, i)
	}
	return nil
}

func issuer(r rawIssuer) (*Issuer, error) {
	if !slug(r.Name, issuerNameMax) {
		return nil, policyError("issuer name %q", r.Name)
	}
	u, err := httpsURL(r.Issuer)
	if err != nil {
		return nil, policyError("issuer %s: %v", r.Name, err)
	}
	i := &Issuer{Name: r.Name, URL: r.Issuer, Algorithms: r.Algorithms, MaxLifetime: DefaultLifetime}
	if err := i.keySource(r, u); err != nil {
		return nil, err
	}
	if r.CA != "" {
		ca, err := machine.ParseRef(r.CA)
		if err != nil {
			return nil, policyError("issuer %s: ca", r.Name)
		}
		i.CA = &ca
	}
	if len(i.Algorithms) == 0 {
		i.Algorithms = []string{crypto.JWSAlgRS256}
	}
	for _, a := range i.Algorithms {
		if !contains([]string{crypto.JWSAlgRS256, crypto.JWSAlgES256}, a) {
			return nil, policyError("issuer %s: algorithm %q", r.Name, a)
		}
	}
	i.MaxLifetime, err = duration(r.MaxLifetime, DefaultLifetime, MaxLifetime)
	if err != nil {
		return nil, policyError("issuer %s: max_lifetime: %v", r.Name, err)
	}
	return i, nil
}

// keySource sets exactly one of the fetched (jwks_url on the issuer's host and port) and the pinned key set.
func (i *Issuer) keySource(r rawIssuer, iss *url.URL) error {
	if len(r.JWKS) != 0 {
		if r.JWKSURL != "" {
			return policyError("issuer %s: both jwks and jwks_url", r.Name)
		}
		s, err := ParseKeySet(r.JWKS)
		if err != nil {
			return policyError("issuer %s: jwks: %v", r.Name, err)
		}
		i.Pinned = s
		return nil
	}
	u, err := httpsURL(r.JWKSURL)
	if err != nil {
		return policyError("issuer %s: jwks_url: %v", r.Name, err)
	}
	if u.Host != iss.Host {
		return policyError("issuer %s: jwks_url is not on the issuer's host", r.Name)
	}
	i.JWKSURL = r.JWKSURL
	return nil
}

// httpsURL accepts an https URL with a host and without user info, query or fragment.
func httpsURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("not a URL")
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("not https")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("no host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("user info")
	}
	if u.RawQuery != "" {
		return nil, fmt.Errorf("query")
	}
	if strings.Contains(s, "#") {
		return nil, fmt.Errorf("fragment")
	}
	return u, nil
}

// duration parses a Go duration of minDuration…max; empty means def.
func duration(s string, def, max time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("not a duration")
	}
	if d < minDuration {
		return 0, fmt.Errorf("below %s", minDuration)
	}
	if d > max {
		return 0, fmt.Errorf("above %s", max)
	}
	return d, nil
}

// bounded returns v, def for 0, and an error outside 1…max.
func bounded(v, def, max int) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < 1 {
		return 0, fmt.Errorf("below 1")
	}
	if v > max {
		return 0, fmt.Errorf("above %d", max)
	}
	return v, nil
}

func (p *Policy) targets(list []rawTarget) error {
	if len(list) > maxTargets {
		return policyError("more than %d postgres targets", maxTargets)
	}
	for _, r := range list {
		t, err := target(r)
		if err != nil {
			return err
		}
		if p.Targets[t.Name] != nil {
			return policyError("duplicate postgres target %q", t.Name)
		}
		p.Targets[t.Name] = t
	}
	return nil
}

func target(r rawTarget) (*PGTarget, error) {
	if !slug(r.Name, issuerNameMax) {
		return nil, policyError("postgres target name %q", r.Name)
	}
	t := &PGTarget{Name: r.Name, Host: r.Host, Database: r.Database, TLS: r.TLS}
	if !hostName(r.Host) {
		return nil, policyError("postgres %s: host", r.Name)
	}
	port, err := bounded(r.Port, defaultPGPort, 65535)
	if err != nil {
		return nil, policyError("postgres %s: port %v", r.Name, err)
	}
	t.Port = port
	if !Identifier(r.Database) {
		return nil, policyError("postgres %s: database", r.Name)
	}
	if r.Owner != nil {
		return nil, policyError("postgres %s: owner was removed, a dropped user's objects are dropped (BR-25)", r.Name)
	}
	admin, err := machine.ParseRef(r.Admin)
	if err != nil {
		return nil, policyError("postgres %s: admin", r.Name)
	}
	t.Admin = admin
	if err := t.tls(r); err != nil {
		return nil, err
	}
	t.MaxRoles, err = bounded(r.MaxRoles, defaultMaxRoles, maxMaxRoles)
	if err != nil {
		return nil, policyError("postgres %s: max_roles %v", r.Name, err)
	}
	return t, nil
}

func (t *PGTarget) tls(r rawTarget) error {
	switch r.TLS {
	case "":
		t.TLS = TLSVerifyFull
	case TLSVerifyFull:
	case TLSDisable:
		if !Loopback(r.Host) {
			return policyError("postgres %s: tls disable needs a loopback host", r.Name)
		}
	default:
		return policyError("postgres %s: tls %q", r.Name, r.TLS)
	}
	if r.CA == "" {
		return nil
	}
	ca, err := machine.ParseRef(r.CA)
	if err != nil {
		return policyError("postgres %s: ca", r.Name)
	}
	t.CA = &ca
	return nil
}

// Loopback reports whether host is "localhost" or a loopback IP address.
func Loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	return net.ParseIP(host).IsLoopback()
}

// hostName accepts a DNS name or an IP address of at most 253 characters.
func hostName(h string) bool {
	if len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	if !inAlphabet(h, alnumAlphabet+".-") {
		return false
	}
	return strings.IndexByte(alnumAlphabet, h[0]) >= 0
}

// Identifier reports whether s is a Postgres identifier of BR-11: [a-z_][a-z0-9_]{0,62}.
func Identifier(s string) bool {
	if len(s) > maxIdentifier {
		return false
	}
	if !inAlphabet(s, identAlphabet) {
		return false
	}
	return strings.IndexByte(identStart, s[0]) >= 0
}

// slug reports whether s matches [a-z0-9][a-z0-9-]{0,max-1}.
func slug(s string, max int) bool {
	if len(s) > max {
		return false
	}
	if !inAlphabet(s, slugAlphabet) {
		return false
	}
	return strings.IndexByte(slugStart, s[0]) >= 0
}

func (p *Policy) cas(list []rawCA) error {
	if len(list) > maxCAs {
		return policyError("more than %d ssh CAs", maxCAs)
	}
	for _, r := range list {
		if !slug(r.Name, issuerNameMax) {
			return policyError("ssh CA name %q", r.Name)
		}
		if p.CAs[r.Name] != nil {
			return policyError("duplicate ssh CA %q", r.Name)
		}
		key, err := machine.ParseRef(r.Key)
		if err != nil {
			return policyError("ssh CA %s: key", r.Name)
		}
		p.CAs[r.Name] = &SSHCA{Name: r.Name, Key: key}
	}
	return nil
}

func (p *Policy) roles(list []rawRole) error {
	if len(list) > maxRoles {
		return policyError("more than %d roles", maxRoles)
	}
	for _, r := range list {
		role, err := p.role(r)
		if err != nil {
			return err
		}
		if p.Roles[role.Name] != nil {
			return policyError("duplicate role %q", role.Name)
		}
		p.Roles[role.Name] = role
	}
	return nil
}

func (p *Policy) role(r rawRole) (*Role, error) {
	if !slug(r.Name, roleNameMax) {
		return nil, policyError("role name %q", r.Name)
	}
	role := &Role{Name: r.Name, Claims: r.Claims}
	for _, i := range p.Issuers {
		if i.Name == r.Issuer {
			role.Issuer = i
		}
	}
	if role.Issuer == nil {
		return nil, policyError("role %s: unknown issuer %q", r.Name, r.Issuer)
	}
	if err := checkClaims(r.Name, r.Claims); err != nil {
		return nil, err
	}
	var err error
	if role.MaxPerHour, err = bounded(r.MaxPerHour, defaultPerHour, maxPerHour); err != nil {
		return nil, policyError("role %s: max_per_hour %v", r.Name, err)
	}
	if role.Secrets, err = p.secrets(r); err != nil {
		return nil, err
	}
	if role.Postgres, err = p.rolePG(r); err != nil {
		return nil, err
	}
	if role.SSH, err = p.roleSSH(r); err != nil {
		return nil, err
	}
	if len(role.Secrets) == 0 {
		if role.Postgres == nil {
			if role.SSH == nil {
				return nil, policyError("role %s issues nothing", r.Name)
			}
		}
	}
	return role, nil
}

// checkClaims enforces BR-14: names, patterns, a repository constraint of the form owner/name or owner/*, and a
// constraint on ref or environment (a bare * in either is refused: it would match every branch or environment).
func checkClaims(role string, claims map[string][]string) error {
	for name, patterns := range claims {
		if err := checkClaim(name, patterns); err != nil {
			return policyError("role %s: claim %s: %v", role, name, err)
		}
	}
	repos, ok := claims["repository"]
	if !ok {
		return policyError("role %s: no repository constraint", role)
	}
	for _, r := range repos {
		if !repositoryPattern(r) {
			return policyError("role %s: repository pattern %q (owner/name or owner/*)", role, r)
		}
	}
	for _, name := range []string{"ref", "environment"} {
		if contains(claims[name], "*") {
			return policyError("role %s: %s * constrains nothing", role, name)
		}
	}
	if _, ok := claims["ref"]; ok {
		return nil
	}
	if _, ok := claims["environment"]; ok {
		return nil
	}
	return policyError("role %s: neither ref nor environment is constrained", role)
}

func checkClaim(name string, patterns []string) error {
	if !Identifier(name) {
		return fmt.Errorf("name")
	}
	if contains(registeredClaims, name) {
		return fmt.Errorf("registered claim")
	}
	if len(patterns) == 0 {
		return fmt.Errorf("no pattern")
	}
	if len(patterns) > maxPatterns {
		return fmt.Errorf("more than %d patterns", maxPatterns)
	}
	for _, p := range patterns {
		if len(p) > maxClaimValue {
			return fmt.Errorf("pattern too long")
		}
		if strings.Contains(strings.TrimSuffix(p, "*"), "*") {
			return fmt.Errorf("* only at the end")
		}
	}
	return nil
}

// repositoryPattern accepts owner/name or owner/* (owner non-empty, no * before the end).
func repositoryPattern(p string) bool {
	owner, name, _ := strings.Cut(p, "/") // without a slash name is empty
	if owner == "" {
		return false
	}
	return name != "" // a * in the owner is not at the end of the pattern, which checkClaim refused

}

func (p *Policy) secrets(r rawRole) ([]SecretSpec, error) {
	if len(r.Secrets) > maxSecrets {
		return nil, policyError("role %s: more than %d secrets", r.Name, maxSecrets)
	}
	var out []SecretSpec
	seen := map[string]bool{}
	for _, s := range r.Secrets {
		if !EnvAllowed(s.Env) {
			return nil, policyError("role %s: env name %q is invalid or reserved", r.Name, s.Env)
		}
		if seen[s.Env] {
			return nil, policyError("role %s: duplicate env name %q", r.Name, s.Env)
		}
		seen[s.Env] = true
		ref, err := machine.ParseRef(s.Ref)
		if err != nil {
			return nil, policyError("role %s: secret %s: reference", r.Name, s.Env)
		}
		if p.ownKey(ref) {
			return nil, policyError("role %s: secret %s names a key of the broker", r.Name, s.Env)
		}
		out = append(out, SecretSpec{Env: s.Env, Ref: ref})
	}
	return out, nil
}

// ownKey reports whether ref names the item of one of the broker's own keys (ownRefs): an SSH CA key, a Postgres
// admin credential or an agent role's adapter credential (BR-13, BR-38).
func (p *Policy) ownKey(ref machine.Ref) bool {
	for _, own := range p.ownRefs() {
		own.Field = ref.Field // another field of the same item counts
		if own == ref {
			return true
		}
	}
	return false
}

func (p *Policy) rolePG(r rawRole) (*PGSpec, error) {
	if r.Postgres == nil {
		return nil, nil
	}
	x := r.Postgres
	t := p.Targets[x.Target]
	if t == nil {
		return nil, policyError("role %s: unknown postgres target %q", r.Name, x.Target)
	}
	if len(x.Roles) == 0 {
		return nil, policyError("role %s: no template roles", r.Name)
	}
	if len(x.Roles) > maxTemplates {
		return nil, policyError("role %s: more than %d template roles", r.Name, maxTemplates)
	}
	for _, tr := range x.Roles {
		if !Identifier(tr) {
			return nil, policyError("role %s: template role %q", r.Name, tr)
		}
		if strings.HasPrefix(tr, RolePrefix) {
			return nil, policyError("role %s: template role %q has the reserved prefix", r.Name, tr)
		}
	}
	ttl, err := duration(x.TTL, DefaultPGTTL, MaxCredentialTTL)
	if err != nil {
		return nil, policyError("role %s: postgres ttl: %v", r.Name, err)
	}
	limit, err := bounded(x.ConnectionLimit, defaultConnLimit, maxConnLimit)
	if err != nil {
		return nil, policyError("role %s: connection_limit %v", r.Name, err)
	}
	return &PGSpec{Target: t, Roles: x.Roles, TTL: ttl, ConnectionLimit: limit}, nil
}

func (p *Policy) roleSSH(r rawRole) (*SSHSpec, error) {
	if r.SSH == nil {
		return nil, nil
	}
	x := r.SSH
	ca := p.CAs[x.CA]
	if ca == nil {
		return nil, policyError("role %s: unknown ssh CA %q", r.Name, x.CA)
	}
	s := &SSHSpec{CA: ca, Type: x.Type, Principals: x.Principals, SourceAddresses: x.SourceAddresses,
		ForceCommand: x.ForceCommand, Extensions: x.Extensions}
	if s.Type == "" {
		s.Type = crypto.SSHCertUser
	}
	if err := s.check(r.Name); err != nil {
		return nil, err
	}
	ttl, err := duration(x.TTL, DefaultSSHTTL, MaxCredentialTTL)
	if err != nil {
		return nil, policyError("role %s: ssh ttl: %v", r.Name, err)
	}
	s.TTL = ttl
	return s, nil
}

func (s *SSHSpec) check(role string) error {
	if !contains([]string{crypto.SSHCertUser, crypto.SSHCertHost}, s.Type) {
		return policyError("role %s: ssh type %q", role, s.Type)
	}
	if len(s.Principals) == 0 {
		return policyError("role %s: no principals", role)
	}
	if len(s.Principals) > maxPrincipals {
		return policyError("role %s: more than %d principals", role, maxPrincipals)
	}
	for _, pr := range s.Principals {
		if !principal(pr) {
			return policyError("role %s: principal %q", role, pr)
		}
	}
	return s.userOptions(role)
}

// principal accepts 1…128 printable ASCII characters without space and comma.
func principal(p string) bool {
	if len(p) > maxPrincipal {
		return false
	}
	if !inAlphabet(p, printableAlphabet) {
		return false
	}
	return !strings.ContainsAny(p, " ,")
}

// userOptions checks source addresses, force command and extensions, which only user certificates carry.
func (s *SSHSpec) userOptions(role string) error {
	if s.Type == crypto.SSHCertHost {
		if len(s.SourceAddresses)+len(s.ForceCommand)+len(s.Extensions) != 0 {
			return policyError("role %s: a host certificate has no options or extensions", role)
		}
	}
	if len(s.SourceAddresses) > maxSources {
		return policyError("role %s: more than %d source addresses", role, maxSources)
	}
	for _, a := range s.SourceAddresses {
		if _, err := netip.ParsePrefix(a); err != nil {
			return policyError("role %s: source address %q", role, a)
		}
	}
	if len(s.ForceCommand) > maxForceCommand {
		return policyError("role %s: force_command too long", role)
	}
	if s.ForceCommand != "" {
		if !inAlphabet(s.ForceCommand, printableAlphabet) {
			return policyError("role %s: force_command", role)
		}
	}
	for _, e := range s.Extensions {
		if !contains(sshExtensions, e) {
			return policyError("role %s: extension %q", role, e)
		}
	}
	return nil
}

// Match reports whether the token's claims satisfy every claim of the role (BR-14).
func (r *Role) Match(claims map[string]json.RawMessage) bool {
	for name, patterns := range r.Claims {
		v, ok := ClaimText(claims[name])
		if !ok {
			return false
		}
		if !matchAny(patterns, v) {
			return false
		}
	}
	return true
}

func matchAny(patterns []string, v string) bool {
	for _, p := range patterns {
		if matchPattern(p, v) {
			return true
		}
	}
	return false
}

// matchPattern: an exact value, or a prefix followed by one trailing *.
func matchPattern(p, v string) bool {
	prefix, wild := strings.CutSuffix(p, "*")
	if wild {
		return strings.HasPrefix(v, prefix)
	}
	return p == v
}
