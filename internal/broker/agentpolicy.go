package broker

import (
	"fmt"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/internal/broker/tokens"
)

// adapterKinds lists the adapters of an agent role (BR-38).
const adapterKinds = "forgejo, github_app, oauth2, ssh, proxmox, cloudflare"

// Limits of the agent roles (BR-38).
const (
	maxAgentRoles      = 64
	DefaultAgentTTL    = 15 * time.Minute
	MaxAgentTTL        = time.Hour
	defaultAgentPerHr  = 60
	maxForgejoUser     = 255
	maxForgejoScopes   = 16
	maxScope           = 64
	maxRepositories    = 100
	maxRepository      = 100
	maxPermissions     = 64
	maxPermission      = 64
	maxClientID        = 256
	maxOAuthScopes     = 32
	maxOAuthScope      = 128
	maxOAuthAudience   = 256
	maxSSHHosts        = 64
	forgejoScopeAlpha  = "abcdefghijklmnopqrstuvwxyz:-"
	permissionAlphabet = "abcdefghijklmnopqrstuvwxyz_"
	// scopeAlphabet is the scope-token alphabet of RFC 6749 §3.3: %x21 / %x23-5B / %x5D-7E.
	scopeAlphabet = "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~"
)

// permissionLevels are the levels a GitHub App token request may name (BR-38).
var permissionLevels = []string{"read", "write", "admin"}

// AgentRole is an agent role of the policy (BR-38): the longest life of a token, the per-hour limit and exactly one
// adapter.
type AgentRole struct {
	Name       string
	TTL        time.Duration
	MaxPerHour int
	Forgejo    *ForgejoSpec
	GitHub     *GitHubSpec
	OAuth2     *OAuth2Spec
	SSH        *AgentSSHSpec
	Proxmox    *ProxmoxSpec
	Cloudflare *CloudflareSpec
}

// AgentSSHSpec is the user certificate of an agent role of kind ssh (BR-38): the CA, principals and options with the
// rules of BR-13 (type user; TTL is the role's ttl) and the destinations, each an AG-3 host name with the host keys
// or host CAs that the agent side restricts the certificate's key to (09 SA-13).
type AgentSSHSpec struct {
	SSHSpec
	Hosts map[string][]items.SSHHostRule
}

// ForgejoSpec mints personal access tokens of a bot user at Forgejo or Gitea.
type ForgejoSpec struct {
	URL      string
	User     string
	Password machine.Ref
	Scopes   []string
	CA       *machine.Ref
}

// GitHubSpec mints installation access tokens of a GitHub App.
type GitHubSpec struct {
	API            string
	AppID          int64
	InstallationID int64
	Key            machine.Ref
	Repositories   []string
	Permissions    map[string]string
}

// OAuth2 grants of an agent role (BR-38).
const (
	GrantClientCredentials = "client_credentials"
	GrantRefreshToken      = "refresh_token"
)

// OAuth2Spec runs the client credentials grant or the refresh token grant at an IdP's token endpoint. ClientSecret
// is nil for a public client (refresh token grant only), RefreshToken is set exactly for the refresh token grant.
type OAuth2Spec struct {
	TokenURL     string
	Grant        string
	ClientID     string
	ClientSecret *machine.Ref
	RefreshToken *machine.Ref
	Scopes       []string
	Audience     string
	CA           *machine.Ref
}

// ProxmoxSpec mints API tokens of a bot user at Proxmox VE (privilege separation off: the user's ACLs).
type ProxmoxSpec struct {
	URL      string
	User     string
	Password machine.Ref
	CA       *machine.Ref
}

// CloudflareSpec mints Cloudflare API tokens with a parent token that may create tokens: account tokens when
// AccountID is set, user tokens otherwise.
type CloudflareSpec struct {
	API        string
	Token      machine.Ref
	AccountID  string
	Policies   []tokens.CloudflarePolicy
	RequestIPs []string
}

// credentials returns the references of the role's adapter credentials: the broker's own keys (BR-38, BR-13).
func (r *AgentRole) credentials() []machine.Ref {
	if r.Forgejo != nil {
		return []machine.Ref{r.Forgejo.Password}
	}
	if r.GitHub != nil {
		return []machine.Ref{r.GitHub.Key}
	}
	if r.SSH != nil {
		return nil // the CA key is an own key of ssh_cas already
	}
	if r.Proxmox != nil {
		return []machine.Ref{r.Proxmox.Password}
	}
	if r.Cloudflare != nil {
		return []machine.Ref{r.Cloudflare.Token}
	}
	var out []machine.Ref
	for _, ref := range []*machine.Ref{r.OAuth2.ClientSecret, r.OAuth2.RefreshToken} {
		if ref != nil {
			out = append(out, *ref)
		}
	}
	return out
}

type rawAgentRole struct {
	Name       string         `json:"name"`
	TTL        string         `json:"ttl"`
	MaxPerHour int            `json:"max_per_hour"`
	Forgejo    *rawForgejo    `json:"forgejo"`
	GitHubApp  *rawGitHub     `json:"github_app"`
	OAuth2     *rawOAuth2     `json:"oauth2"`
	SSH        *rawAgentSSH   `json:"ssh"`
	Proxmox    *rawProxmox    `json:"proxmox"`
	Cloudflare *rawCloudflare `json:"cloudflare"`
}

type rawProxmox struct {
	URL      string `json:"url"`
	User     string `json:"user"`
	Password string `json:"password"`
	CA       string `json:"ca"`
}

type rawCloudflare struct {
	API        string                    `json:"api"`
	Token      string                    `json:"token"`
	AccountID  string                    `json:"account_id"`
	Policies   []tokens.CloudflarePolicy `json:"policies"`
	RequestIPs []string                  `json:"request_ips"`
}

type rawAgentSSH struct {
	CA              string       `json:"ca"`
	Principals      []string     `json:"principals"`
	SourceAddresses []string     `json:"source_addresses"`
	ForceCommand    string       `json:"force_command"`
	Extensions      []string     `json:"extensions"`
	Hosts           []rawSSHHost `json:"hosts"`
}

type rawSSHHost struct {
	Name string   `json:"name"`
	Keys []string `json:"keys"`
	CA   bool     `json:"ca"`
}

type rawForgejo struct {
	URL      string   `json:"url"`
	User     string   `json:"user"`
	Password string   `json:"password"`
	Scopes   []string `json:"scopes"`
	CA       string   `json:"ca"`
}

type rawGitHub struct {
	API            string            `json:"api"`
	AppID          int64             `json:"app_id"`
	InstallationID int64             `json:"installation_id"`
	Key            string            `json:"key"`
	Repositories   []string          `json:"repositories"`
	Permissions    map[string]string `json:"permissions"`
}

type rawOAuth2 struct {
	TokenURL     string   `json:"token_url"`
	Grant        string   `json:"grant"`
	RefreshToken string   `json:"refresh_token"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes"`
	Audience     string   `json:"audience"`
	CA           string   `json:"ca"`
}

// agentRoles parses the agent roles (BR-38): at most maxAgentRoles, names unique among them.
func (p *Policy) agentRoles(list []rawAgentRole) error {
	if len(list) > maxAgentRoles {
		return policyError("more than %d agent roles", maxAgentRoles)
	}
	for _, r := range list {
		role, err := agentRole(r, p.CAs)
		if err != nil {
			return err
		}
		if p.AgentRoles[role.Name] != nil {
			return policyError("duplicate agent role %q", role.Name)
		}
		p.AgentRoles[role.Name] = role
	}
	return nil
}

// agentRole parses one agent role: name, ttl, max_per_hour and exactly one adapter; cas are the policy's SSH CAs.
func agentRole(r rawAgentRole, cas map[string]*SSHCA) (*AgentRole, error) {
	if !slug(r.Name, roleNameMax) {
		return nil, policyError("agent role name %q", r.Name)
	}
	role := &AgentRole{Name: r.Name}
	var err error
	if role.TTL, err = duration(r.TTL, DefaultAgentTTL, MaxAgentTTL); err != nil {
		return nil, policyError("agent role %s: ttl: %v", r.Name, err)
	}
	if role.MaxPerHour, err = bounded(r.MaxPerHour, defaultAgentPerHr, maxPerHour); err != nil {
		return nil, policyError("agent role %s: max_per_hour %v", r.Name, err)
	}
	n := 0
	if r.Forgejo != nil {
		n++
		if role.Forgejo, err = forgejoSpec(r.Name, r.Forgejo); err != nil {
			return nil, err
		}
	}
	if r.GitHubApp != nil {
		n++
		if role.GitHub, err = gitHubSpec(r.Name, r.GitHubApp); err != nil {
			return nil, err
		}
	}
	if r.OAuth2 != nil {
		n++
		if role.OAuth2, err = oauth2Spec(r.Name, r.OAuth2); err != nil {
			return nil, err
		}
	}
	if r.SSH != nil {
		n++
		if role.SSH, err = agentSSHSpec(r.Name, r.SSH, cas, role.TTL); err != nil {
			return nil, err
		}
	}
	if r.Proxmox != nil {
		n++
		if role.Proxmox, err = proxmoxSpec(r.Name, r.Proxmox); err != nil {
			return nil, err
		}
	}
	if r.Cloudflare != nil {
		n++
		if role.Cloudflare, err = cloudflareSpec(r.Name, r.Cloudflare); err != nil {
			return nil, err
		}
	}
	if n != 1 {
		return nil, policyError("agent role %s needs exactly one of %s", r.Name, adapterKinds)
	}
	return role, nil
}

// agentSSHSpec parses the ssh adapter of an agent role (BR-38): a CA of ssh_cas, principals and options as BR-13 for a
// user certificate, and 1…maxSSHHosts destinations with unique names.
func agentSSHSpec(role string, r *rawAgentSSH, cas map[string]*SSHCA, ttl time.Duration) (*AgentSSHSpec, error) {
	ca := cas[r.CA]
	if ca == nil {
		return nil, policyError("agent role %s: unknown ssh CA %q", role, r.CA)
	}
	s := &AgentSSHSpec{SSHSpec: SSHSpec{CA: ca, Type: crypto.SSHCertUser, Principals: r.Principals, TTL: ttl,
		SourceAddresses: r.SourceAddresses, ForceCommand: r.ForceCommand, Extensions: r.Extensions},
		Hosts: map[string][]items.SSHHostRule{}}
	if err := s.check(role); err != nil { // the reasons of BR-13 ("role NAME: …")
		return nil, err
	}
	if len(r.Hosts) == 0 {
		return nil, policyError("agent role %s: no ssh hosts", role)
	}
	if len(r.Hosts) > maxSSHHosts {
		return nil, policyError("agent role %s: more than %d ssh hosts", role, maxSSHHosts)
	}
	for _, h := range r.Hosts {
		rules, err := sshHost(role, h)
		if err != nil {
			return nil, err
		}
		if s.Hosts[h.Name] != nil {
			return nil, policyError("agent role %s: duplicate ssh host %q", role, h.Name)
		}
		s.Hosts[h.Name] = rules
	}
	return s, nil
}

// sshHost parses one destination: an AG-3 host name and 1…agent.MaxSSHHostKeys authorized_keys lines (no options)
// of host keys, or of host CAs with ca.
func sshHost(role string, h rawSSHHost) ([]items.SSHHostRule, error) {
	if !items.ValidAgentHost(h.Name) {
		return nil, policyError("agent role %s: ssh host name %q", role, h.Name)
	}
	if len(h.Keys) == 0 {
		return nil, policyError("agent role %s: ssh host %s has no keys", role, h.Name)
	}
	if len(h.Keys) > agent.MaxSSHHostKeys {
		return nil, policyError("agent role %s: ssh host %s has more than %d keys", role, h.Name, agent.MaxSSHHostKeys)
	}
	out := make([]items.SSHHostRule, 0, len(h.Keys))
	for _, line := range h.Keys {
		blob, _, err := crypto.ParseSSHAuthorizedKey(line)
		if err != nil {
			return nil, policyError("agent role %s: ssh host %s: a key is no authorized_keys line of an allowed type",
				role, h.Name)
		}
		out = append(out, items.SSHHostRule{Key: blob, CA: h.CA})
	}
	return out, nil
}

// serviceURL checks the URL of an adapter's service: the rules of httpsURL; http:// only where loopbackHTTP allows
// it and on a loopback host (tests); a base URL (the adapters append paths) without a trailing slash.
func serviceURL(s string, loopbackHTTP, base bool) error {
	https := s
	rest, plain := strings.CutPrefix(s, "http://")
	if plain {
		https = "https://" + rest
	}
	u, err := httpsURL(https)
	if err != nil {
		return err
	}
	if plain {
		if !loopbackHTTP {
			return fmt.Errorf("not https")
		}
		if !Loopback(u.Hostname()) {
			return fmt.Errorf("http only on a loopback host")
		}
	}
	if base {
		if strings.HasSuffix(s, "/") {
			return fmt.Errorf("trailing slash")
		}
	}
	return nil
}

// optionalRef parses an optional reference ("" is none).
func optionalRef(s string) (*machine.Ref, error) {
	if s == "" {
		return nil, nil
	}
	r, err := machine.ParseRef(s)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// limited reports whether s is 1…limit bytes of alphabet.
func limited(s, alphabet string, limit int) bool {
	if len(s) > limit {
		return false
	}
	return inAlphabet(s, alphabet)
}

func forgejoSpec(role string, r *rawForgejo) (*ForgejoSpec, error) {
	if err := serviceURL(r.URL, true, true); err != nil {
		return nil, policyError("agent role %s: forgejo url: %v", role, err)
	}
	if !limited(r.User, printableAlphabet, maxForgejoUser) {
		return nil, policyError("agent role %s: forgejo user", role)
	}
	if strings.Contains(r.User, ":") {
		return nil, policyError("agent role %s: forgejo user", role)
	}
	pw, err := machine.ParseRef(r.Password)
	if err != nil {
		return nil, policyError("agent role %s: forgejo password", role)
	}
	if len(r.Scopes) == 0 {
		return nil, policyError("agent role %s: no forgejo scopes", role)
	}
	if len(r.Scopes) > maxForgejoScopes {
		return nil, policyError("agent role %s: more than %d forgejo scopes", role, maxForgejoScopes)
	}
	for _, s := range r.Scopes {
		if !limited(s, forgejoScopeAlpha, maxScope) {
			return nil, policyError("agent role %s: forgejo scope %q", role, s)
		}
	}
	ca, err := optionalRef(r.CA)
	if err != nil {
		return nil, policyError("agent role %s: forgejo ca", role)
	}
	return &ForgejoSpec{URL: r.URL, User: r.User, Password: pw, Scopes: r.Scopes, CA: ca}, nil
}

func gitHubSpec(role string, r *rawGitHub) (*GitHubSpec, error) {
	if err := serviceURL(r.API, false, true); err != nil {
		return nil, policyError("agent role %s: github api: %v", role, err)
	}
	if r.AppID < 1 {
		return nil, policyError("agent role %s: github app_id", role)
	}
	if r.InstallationID < 1 {
		return nil, policyError("agent role %s: github installation_id", role)
	}
	key, err := machine.ParseRef(r.Key)
	if err != nil {
		return nil, policyError("agent role %s: github key", role)
	}
	if len(r.Repositories) > maxRepositories {
		return nil, policyError("agent role %s: more than %d github repositories", role, maxRepositories)
	}
	for _, repo := range r.Repositories {
		if !limited(repo, nameAlphabet, maxRepository) {
			return nil, policyError("agent role %s: github repository %q", role, repo)
		}
	}
	if len(r.Permissions) > maxPermissions {
		return nil, policyError("agent role %s: more than %d github permissions", role, maxPermissions)
	}
	for name, level := range r.Permissions {
		if !limited(name, permissionAlphabet, maxPermission) {
			return nil, policyError("agent role %s: github permission %q", role, name)
		}
		if !contains(permissionLevels, level) {
			return nil, policyError("agent role %s: github permission %s: level %q", role, name, level)
		}
	}
	return &GitHubSpec{API: r.API, AppID: r.AppID, InstallationID: r.InstallationID, Key: key,
		Repositories: r.Repositories, Permissions: r.Permissions}, nil
}

func oauth2Spec(role string, r *rawOAuth2) (*OAuth2Spec, error) {
	if err := serviceURL(r.TokenURL, false, false); err != nil {
		return nil, policyError("agent role %s: oauth2 token_url: %v", role, err)
	}
	if !limited(r.ClientID, printableAlphabet, maxClientID) {
		return nil, policyError("agent role %s: oauth2 client_id", role)
	}
	grant, refresh, err := oauth2Grant(role, r)
	if err != nil {
		return nil, err
	}
	secret, err := optionalRef(r.ClientSecret)
	if err != nil {
		return nil, policyError("agent role %s: oauth2 client_secret", role)
	}
	if secret == nil {
		if refresh == nil {
			return nil, policyError("agent role %s: oauth2 client_secret (required for %s)", role, grant)
		}
	}
	if len(r.Scopes) > maxOAuthScopes {
		return nil, policyError("agent role %s: more than %d oauth2 scopes", role, maxOAuthScopes)
	}
	for _, s := range r.Scopes {
		if !limited(s, scopeAlphabet, maxOAuthScope) {
			return nil, policyError("agent role %s: oauth2 scope %q", role, s)
		}
	}
	if r.Audience != "" {
		if !limited(r.Audience, printableAlphabet, maxOAuthAudience) {
			return nil, policyError("agent role %s: oauth2 audience", role)
		}
	}
	ca, err := optionalRef(r.CA)
	if err != nil {
		return nil, policyError("agent role %s: oauth2 ca", role)
	}
	return &OAuth2Spec{TokenURL: r.TokenURL, Grant: grant, ClientID: r.ClientID, ClientSecret: secret,
		RefreshToken: refresh, Scopes: r.Scopes, Audience: r.Audience, CA: ca}, nil
}

// oauth2Grant returns the grant of an oauth2 adapter (client_credentials by default) and, for refresh_token, the
// reference of the refresh token, which the other grant must not name.
func oauth2Grant(role string, r *rawOAuth2) (string, *machine.Ref, error) {
	switch r.Grant {
	case "", GrantClientCredentials:
		if r.RefreshToken != "" {
			return "", nil, policyError("agent role %s: oauth2 refresh_token only with grant %s", role,
				GrantRefreshToken)
		}
		return GrantClientCredentials, nil, nil
	case GrantRefreshToken:
		ref, err := machine.ParseRef(r.RefreshToken)
		if err != nil {
			return "", nil, policyError("agent role %s: oauth2 refresh_token", role)
		}
		return GrantRefreshToken, &ref, nil
	default:
		return "", nil, policyError("agent role %s: oauth2 grant %q", role, r.Grant)
	}
}

// proxmoxSpec parses the proxmox adapter (BR-38): the base URL (Forgejo's rules), a user id name@realm, the
// password reference and an optional CA bundle.
func proxmoxSpec(role string, r *rawProxmox) (*ProxmoxSpec, error) {
	if err := serviceURL(r.URL, true, true); err != nil {
		return nil, policyError("agent role %s: proxmox url: %v", role, err)
	}
	if !tokens.ValidProxmoxUser(r.User) {
		return nil, policyError("agent role %s: proxmox user %q (name@realm)", role, r.User)
	}
	pw, err := machine.ParseRef(r.Password)
	if err != nil {
		return nil, policyError("agent role %s: proxmox password", role)
	}
	ca, err := optionalRef(r.CA)
	if err != nil {
		return nil, policyError("agent role %s: proxmox ca", role)
	}
	return &ProxmoxSpec{URL: r.URL, User: r.User, Password: pw, CA: ca}, nil
}

// cloudflareSpec parses the cloudflare adapter (BR-38): the API base (https, tokens.CloudflareAPI by default), the
// parent token's reference, an optional account id, the policies and the client addresses of the tokens.
func cloudflareSpec(role string, r *rawCloudflare) (*CloudflareSpec, error) {
	api := r.API
	if api == "" {
		api = tokens.CloudflareAPI
	}
	if err := serviceURL(api, false, true); err != nil {
		return nil, policyError("agent role %s: cloudflare api: %v", role, err)
	}
	tok, err := machine.ParseRef(r.Token)
	if err != nil {
		return nil, policyError("agent role %s: cloudflare token", role)
	}
	if r.AccountID != "" {
		if !tokens.CloudflareID(r.AccountID) {
			return nil, policyError("agent role %s: cloudflare account_id", role)
		}
	}
	if err := tokens.CheckCloudflarePolicies(r.Policies); err != nil {
		return nil, policyError("agent role %s: cloudflare %v", role, err)
	}
	if err := tokens.CheckRequestIPs(r.RequestIPs); err != nil {
		return nil, policyError("agent role %s: cloudflare %v", role, err)
	}
	return &CloudflareSpec{API: api, Token: tok, AccountID: r.AccountID, Policies: r.Policies,
		RequestIPs: r.RequestIPs}, nil
}
