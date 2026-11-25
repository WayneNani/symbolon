// Package job is the CI job's side of the broker (spec/22-broker.md BR-35…BR-37): it requests the platform's ID
// token, exchanges it at the broker over HTTPS and turns the response into environment variables, a $GITHUB_ENV
// file with masks, and SSH key and certificate files. `symbolon broker run|export` (cmd/symbolon) uses it.
package job

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/broker"
)

// Environment of the platforms (GitHub Actions; Forgejo Actions uses the same names).
const (
	EnvRequestURL   = "ACTIONS_ID_TOKEN_REQUEST_URL"
	EnvRequestToken = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
	EnvGitHubEnv    = "GITHUB_ENV"
)

// Limits of BR-35, BR-36.
const (
	maxTokenResponse = 16 << 10
	maxResponse      = 1 << 20
	Timeout          = 60 * time.Second
	// KeyFile and CertFile are the names of the SSH files in the --ssh directory.
	KeyFile  = "id_ed25519"
	CertFile = "id_ed25519-cert.pub"
)

// Errors of this package.
var (
	// ErrPlatform reports a missing or invalid token request of the platform.
	ErrPlatform = errors.New("job: no usable ID token request (GitHub: permissions: id-token: write; Forgejo: enable-openid-connect: true)")
	// ErrBroker reports a broker URL that is not https or a refusal of the broker (with its error code).
	ErrBroker = errors.New("job: broker")
	// ErrValue reports a value that cannot be written safely to an environment file.
	ErrValue = errors.New("job: value cannot be written to the environment file")
)

// Client fetches the ID token and exchanges it. Getenv reads the platform's variables; Roots verifies the broker
// (nil: the system roots).
type Client struct {
	Getenv func(string) string
	Roots  *x509.CertPool
}

// platformClient is the client of the token request: the environment's proxy, no redirects.
func platformClient() *http.Client {
	return &http.Client{Timeout: Timeout, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
		CheckRedirect: noRedirect}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Token requests the platform's ID token for audience (BR-35).
func (c *Client) Token(ctx context.Context, audience string) (string, error) {
	raw, bearer := c.Getenv(EnvRequestURL), c.Getenv(EnvRequestToken)
	if raw == "" {
		return "", ErrPlatform
	}
	if bearer == "" {
		return "", ErrPlatform
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrPlatform
	}
	if !secure(u) {
		return "", fmt.Errorf("%w: the request URL is neither https nor loopback http", ErrPlatform)
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil) // a parsed URL
	req.Header.Set("Authorization", "bearer "+bearer)
	res, err := platformClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrPlatform, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: status %d", ErrPlatform, res.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, maxTokenResponse+1)) // a read error leaves invalid JSON
	if len(b) > maxTokenResponse {
		return "", fmt.Errorf("%w: response too large", ErrPlatform)
	}
	var v struct {
		Value string `json:"value"`
	}
	if json.Unmarshal(b, &v) != nil {
		return "", fmt.Errorf("%w: response", ErrPlatform)
	}
	if v.Value == "" {
		return "", fmt.Errorf("%w: response without value", ErrPlatform)
	}
	return v.Value, nil
}

// secure accepts https, and http on a loopback host (tests).
func secure(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	return net.ParseIP(u.Hostname()).IsLoopback()
}

// Exchange sends the token to the broker at base (an https URL) for role and returns the checked response
// (BR-36). With key, the public key is sent and the certificate must certify it.
func (c *Client) Exchange(ctx context.Context, base, token, role string, key *crypto.SSHKey) (*broker.Response,
	error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("%w: URL", ErrBroker)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%w: the URL must be https", ErrBroker)
	}
	body := broker.Request{Role: role}
	var pub []byte
	if key != nil {
		body.SSHPublicKey, pub = key.AuthorizedKey(""), key.PublicBlob()
	}
	b, _ := json.Marshal(body) // a request always marshals
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(base, "/")+broker.ExchangePath,
		bytes.NewReader(b)) // a parsed URL
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	cl := &http.Client{Timeout: Timeout, CheckRedirect: noRedirect, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: c.Roots}}}
	res, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBroker, err)
	}
	defer func() { _ = res.Body.Close() }()
	rb, _ := io.ReadAll(io.LimitReader(res.Body, maxResponse+1)) // a read error leaves invalid JSON
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rb, &e)
		return nil, fmt.Errorf("%w: status %d %s", ErrBroker, res.StatusCode, code(e.Error))
	}
	return broker.DecodeResponse(rb, pub)
}

// code keeps only an error code of the broker's alphabet (it is printed).
func code(s string) string {
	if len(s) > 32 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte("abcdefghijklmnopqrstuvwxyz_", s[i]) < 0 {
			return ""
		}
	}
	return s
}

// Var is one environment variable.
type Var struct {
	Name  string
	Value string
}

// String hides the value.
func (v Var) String() string { return v.Name + "=" + crypto.Redacted }

// Vars returns the environment of a response (BR-37): the static secrets, then the Postgres user as PG*.
func Vars(r *broker.Response) []Var {
	var out []Var
	for _, s := range r.Secrets {
		out = append(out, Var{s.Env, s.Value})
	}
	if p := r.Postgres; p != nil {
		out = append(out, Var{"PGHOST", p.Host}, Var{"PGPORT", strconv.Itoa(p.Port)},
			Var{"PGDATABASE", p.Database}, Var{"PGUSER", p.User}, Var{"PGPASSWORD", p.Password},
			Var{"PGSSLMODE", p.SSLMode})
	}
	return out
}

// WriteGitHubEnv appends the variables to an environment file of the platforms ($GITHUB_ENV) with a random
// heredoc delimiter per value, and writes an ::add-mask:: command for every line of every value to masks first
// (BR-37). A value that contains its delimiter is refused (practically impossible: 128 random bits).
func WriteGitHubEnv(env, masks io.Writer, vars []Var) error {
	var buf bytes.Buffer
	for _, v := range vars {
		d := delimiterFunc()
		if strings.Contains(v.Value, d) {
			return ErrValue
		}
		fmt.Fprintf(&buf, "%s<<%s\n%s\n%s\n", v.Name, d, v.Value, d)
	}
	for _, v := range vars {
		for _, line := range strings.Split(v.Value, "\n") {
			if strings.TrimSpace(line) != "" {
				if _, err := fmt.Fprintf(masks, "::add-mask::%s\n", line); err != nil {
					return err
				}
			}
		}
	}
	_, err := env.Write(buf.Bytes())
	return err
}

// delimiterFunc makes the heredoc delimiters (a variable for the test of a value that contains one).
var delimiterFunc = delimiter

func delimiter() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand never fails (Go >= 1.24)
	return "SYMBOLON_EOF_" + hex.EncodeToString(b)
}

// NewSSHKey generates the job's Ed25519 key (BR-36).
func NewSSHKey() *crypto.SSHKey {
	k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519) // Ed25519 generation never fails
	return k
}

// WriteSSH writes the key and the certificate into dir (created 0700; files 0600) and returns their paths.
func WriteSSH(dir string, key *crypto.SSHKey, cert string) (keyPath, certPath string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	keyPath, certPath = filepath.Join(dir, KeyFile), filepath.Join(dir, CertFile)
	if err := os.WriteFile(keyPath, []byte(key.MarshalOpenSSH("symbolon-broker", nil)), 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certPath, []byte(cert+"\n"), 0o600); err != nil {
		return "", "", err
	}
	return keyPath, certPath, nil
}
