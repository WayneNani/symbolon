package tokens

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits of the GitHub App adapter.
const (
	// githubMaxRepos is the most repositories a token may be narrowed to.
	githubMaxRepos = 100
	// githubMaxPermissions is the most permissions a token request may name.
	githubMaxPermissions = 64
	// githubMaxToken is the longest installation token accepted.
	githubMaxToken = 255
	// githubIssuedSkew and githubLifetime place the app JWT's iat in the past and its exp in the future (GitHub
	// allows at most 10 minutes).
	githubIssuedSkew = 60
	githubLifetime   = 540
)

// GitHubApp issues installation access tokens of a GitHub App. GitHub gives them a fixed lifetime of one hour;
// the broker's window may be shorter (Issue).
type GitHubApp struct {
	// API is "https://api.github.com" or a GHES API base: https (http only for a loopback host, for tests), no
	// trailing slash, no query, fragment or userinfo.
	API string
	// AppID is the app's id (> 0).
	AppID int64
	// InstallationID is the id of the app's installation (> 0).
	InstallationID int64
	// Key is the app's private key (2048…8192 bits).
	Key *crypto.RS256Key
	// Repositories optionally restricts the token to repositories of the installation by name (not owner/name):
	// 0…100, each [A-Za-z0-9._-]{1,100}.
	Repositories []string
	// Permissions optionally narrows the token's permissions, e.g. {"issues": "write", "contents": "read"}: keys
	// [a-z_]{1,64}, values "read", "write" or "admin".
	Permissions map[string]string
	// Client is the HTTP client (NewClient).
	Client *http.Client
}

// check validates the configuration.
func (g *GitHubApp) check() error {
	if err := checkURL("github api", g.API, true); err != nil {
		return err
	}
	if g.AppID <= 0 {
		return errorf(ErrConfig, "github app id must be positive")
	}
	if g.InstallationID <= 0 {
		return errorf(ErrConfig, "github installation id must be positive")
	}
	if err := checkKey(g.Key); err != nil {
		return err
	}
	if err := checkRepositories(g.Repositories); err != nil {
		return err
	}
	if err := checkPermissions(g.Permissions); err != nil {
		return err
	}
	return checkClient(g.Client)
}

// checkKey refuses a missing key (crypto.ParseRS256Key bounds the modulus to 2048…8192 bits).
func checkKey(k *crypto.RS256Key) error {
	if k == nil {
		return errorf(ErrConfig, "github app key missing")
	}
	return nil
}

// checkRepositories checks the optional repository names.
func checkRepositories(repos []string) error {
	if len(repos) > githubMaxRepos {
		return errorf(ErrConfig, "more than %d github repositories", githubMaxRepos)
	}
	for i, r := range repos {
		if !only(r, repositoryAB, 100) {
			return errorf(ErrConfig, "github repository %d is not [A-Za-z0-9._-]{1,100}", i)
		}
	}
	return nil
}

// checkPermissions checks the optional permissions.
func checkPermissions(perms map[string]string) error {
	if len(perms) > githubMaxPermissions {
		return errorf(ErrConfig, "more than %d github permissions", githubMaxPermissions)
	}
	for k, v := range perms {
		if !only(k, permissionAB, 64) {
			return errorf(ErrConfig, "github permission name is not [a-z_]{1,64}")
		}
		if !permissionLevel(v) {
			return errorf(ErrConfig, "github permission %s: level must be read, write or admin", k)
		}
	}
	return nil
}

// permissionLevel reports whether v is a permission level of a token request.
func permissionLevel(v string) bool {
	switch v {
	case "read", "write", "admin":
		return true
	default:
		return false
	}
}

// b64 is base64url without padding.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// appJWT returns the app's RS256 JWT: iat now-60 s, exp now+540 s, iss the app id as a decimal string.
func (g *GitHubApp) appJWT(now time.Time) string {
	t := now.Unix()
	header := `{"alg":"RS256","typ":"JWT"}`
	claims := `{"iat":` + strconv.FormatInt(t-githubIssuedSkew, 10) + `,"exp":` +
		strconv.FormatInt(t+githubLifetime, 10) + `,"iss":"` + strconv.FormatInt(g.AppID, 10) + `"}`
	input := b64([]byte(header)) + "." + b64([]byte(claims))
	sig := g.Key.SignJWS([]byte(input))
	return input + "." + b64(sig)
}

// Issue creates an installation access token, narrowed to Repositories and Permissions where they are set.
// Expires is the earlier of GitHub's expires_at and now+ttl. The token itself stays valid at GitHub until
// expires_at (one hour): the proxy stops using it at the end of the broker's window, but GitHub does not.
// Ref is "installation/<id>".
func (g *GitHubApp) Issue(ctx context.Context, ttl time.Duration, now time.Time) (Issued, error) {
	if err := checkTTL(ttl); err != nil {
		return Issued{}, err
	}
	if err := g.check(); err != nil {
		return Issued{}, err
	}
	jwt := g.appJWT(now)
	body, _ := json.Marshal(struct { // strings only: Marshal cannot fail
		Repositories []string          `json:"repositories,omitempty"`
		Permissions  map[string]string `json:"permissions,omitempty"`
	}{g.Repositories, g.Permissions})
	id := strconv.FormatInt(g.InstallationID, 10)
	u := g.API + "/app/installations/" + id + "/access_tokens"
	req := newRequest(ctx, http.MethodPost, u, bytes.NewReader(body), "application/json")
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+jwt)
	b, err := call(g.Client, req, http.StatusCreated)
	if err != nil {
		return Issued{}, err
	}
	token, expires, err := parseGitHubToken(b, now)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Value: []byte(token), Expires: earlier(expires, now.Add(ttl)), Ref: "installation/" + id}, nil
}

// parseGitHubToken returns the token and its expiry of an access-token answer: "token" (1…255 visible ASCII
// bytes) and "expires_at" (RFC 3339, after now); unknown members are ignored.
func parseGitHubToken(b []byte, now time.Time) (string, time.Time, error) {
	m, err := object(b)
	if err != nil {
		return "", time.Time{}, err
	}
	token, err := stringMember(m, "token")
	if err != nil {
		return "", time.Time{}, err
	}
	if !visible(token, githubMaxToken) {
		return "", time.Time{}, errorf(ErrResponse, "token is not 1…%d visible ASCII bytes", githubMaxToken)
	}
	at, err := stringMember(m, "expires_at")
	if err != nil {
		return "", time.Time{}, err
	}
	expires, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return "", time.Time{}, errorf(ErrResponse, "expires_at is not RFC 3339")
	}
	if !expires.After(now) {
		return "", time.Time{}, errorf(ErrResponse, "expires_at is not in the future")
	}
	return token, expires, nil
}

// earlier returns the earlier of a and b.
func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
