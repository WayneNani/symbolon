package broker

import (
	"fmt"
	"strings"
	"time"
)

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
}

// ForgejoSpec mints personal access tokens of a bot user at Forgejo or Gitea.
type ForgejoSpec struct {
	URL      string
	User     string
	Password Ref
	Scopes   []string
	CA       *Ref
}

// GitHubSpec mints installation access tokens of a GitHub App.
type GitHubSpec struct {
	API            string
	AppID          int64
	InstallationID int64
	Key            Ref
	Repositories   []string
	Permissions    map[string]string
}

// OAuth2Spec runs the client credentials grant at an IdP's token endpoint.
type OAuth2Spec struct {
	TokenURL     string
	ClientID     string
	ClientSecret Ref
	Scopes       []string
	Audience     string
	CA           *Ref
}

// credentials returns the references of the role's adapter credentials: the broker's own keys (BR-38, BR-13).
func (r *AgentRole) credentials() []Ref {
	if r.Forgejo != nil {
		return []Ref{r.Forgejo.Password}
	}
	if r.GitHub != nil {
		return []Ref{r.GitHub.Key}
	}
	return []Ref{r.OAuth2.ClientSecret}
}

type rawAgentRole struct {
	Name       string      `json:"name"`
	TTL        string      `json:"ttl"`
	MaxPerHour int         `json:"max_per_hour"`
	Forgejo    *rawForgejo `json:"forgejo"`
	GitHubApp  *rawGitHub  `json:"github_app"`
	OAuth2     *rawOAuth2  `json:"oauth2"`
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
		role, err := agentRole(r)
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

// agentRole parses one agent role: name, ttl, max_per_hour and exactly one adapter.
func agentRole(r rawAgentRole) (*AgentRole, error) {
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
	if n != 1 {
		return nil, policyError("agent role %s needs exactly one of forgejo, github_app, oauth2", r.Name)
	}
	return role, nil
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
func optionalRef(s string) (*Ref, error) {
	if s == "" {
		return nil, nil
	}
	r, err := ParseRef(s)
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
	pw, err := ParseRef(r.Password)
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
	key, err := ParseRef(r.Key)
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
	secret, err := ParseRef(r.ClientSecret)
	if err != nil {
		return nil, policyError("agent role %s: oauth2 client_secret", role)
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
	return &OAuth2Spec{TokenURL: r.TokenURL, ClientID: r.ClientID, ClientSecret: secret, Scopes: r.Scopes,
		Audience: r.Audience, CA: ca}, nil
}
