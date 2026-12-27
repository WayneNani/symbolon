package agentproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/internal/agentclient"
)

const sshSocket = "/run/symbolon-proxy/ssh.sock"

// sshCA signs the certificates of the fake broker; hostKey is the host key it names.
type sshCA struct {
	ca, host *crypto.SSHKey
	certs    int
}

func newSSHCA(t *testing.T) *sshCA {
	t.Helper()
	ca, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	host, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	return &sshCA{ca: ca, host: host}
}

// token is the fake broker's SSH token (AG-21) for key: a user certificate and the host key.
func (c *sshCA) token(key []byte) []byte {
	c.certs++
	line, err := c.ca.SignSSHCertificate(key, crypto.SSHCertSpec{Type: crypto.SSHCertUser, KeyID: "k", Serial: 7,
		Principals: []string{"deploy"}, ValidAfter: 1, ValidBefore: 1 << 40})
	if err != nil {
		panic(err)
	}
	info, _ := crypto.ParseSSHCertificate(line)
	return (&agent.SSHToken{V: 1, Cert: info.Blob, Hosts: []items.SSHHostRule{{Key: c.host.PublicBlob()}}}).Encode()
}

// newSSHFixture is newFixture with the SSH secret web (two hosts) and a fake broker.
func newSSHFixture(t *testing.T) (*fixture, *sshCA) {
	t.Helper()
	f := &fixture{up: &upstream{body: "ok"}, ask: &asker{value: "tok-123", window: 60}, now: time.Unix(1000, 0),
		logs: &bytes.Buffer{}}
	ca := newSSHCA(t)
	f.ask.token = ca.token
	p, err := New(Config{Token: proxyPass, Ask: f.ask.ask, Confirm: f.ask.confirm, Upstream: f.up, Purpose: "default purpose",
		Logger: slog.New(slog.NewTextHandler(f.logs, nil)), Now: func() time.Time { return f.now },
		Secrets: []Secret{{Handle: "forgejo", Hosts: []string{"api.example.org"}, Headers: []string{"Authorization"}}},
		SSH: []SSHSecret{{Handle: "web", Hosts: []string{"web-01.example.org", "web-02.example.org:2222",
			"web-03.example.org", "web-04.example.org"}}},
		SSHSocket: sshSocket})
	if err != nil {
		t.Fatal(err)
	}
	f.p = p
	return f, ca
}

func sshURL(query string) string { return "http://" + SSHHost + SSHPath + "?" + query }

// identities lists the identities of the proxy's SSH agent over a pipe (SSH_AGENTC_REQUEST_IDENTITIES): blobs and
// comments.
func identities(t *testing.T, a *sshagent.Agent) ([][]byte, []string) {
	t.Helper()
	msg := exchange(t, a, []byte{11})
	if msg[0] != 12 {
		t.Fatalf("answer %d", msg[0])
	}
	n := binary.BigEndian.Uint32(msg[1:5])
	rest := msg[5:]
	str := func() []byte {
		l := binary.BigEndian.Uint32(rest)
		v := rest[4 : 4+l]
		rest = rest[4+l:]
		return v
	}
	var blobs [][]byte
	var comments []string
	for range n {
		blobs = append(blobs, str())
		comments = append(comments, string(str()))
	}
	return blobs, comments
}

// exchange sends one message to the agent over a pipe and returns the answer.
func exchange(t *testing.T, a *sshagent.Agent, body []byte) []byte {
	t.Helper()
	c, s := net.Pipe()
	done := make(chan struct{})
	go func() {
		_ = a.Serve(context.Background(), s, sshagent.Peer{}) // ends when the pipe closes
		close(done)
	}()
	if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)); err != nil {
		t.Fatal(err)
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, binary.BigEndian.Uint32(h[:]))
	if _, err := io.ReadFull(c, msg); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	<-done
	_ = s.Close()
	return msg
}

// signRequest is SSH_AGENTC_SIGN_REQUEST for blob with some data.
func signRequest(blob []byte) []byte {
	b := []byte{13}
	b = binary.BigEndian.AppendUint32(b, uint32(len(blob)))
	b = append(b, blob...)
	b = binary.BigEndian.AppendUint32(b, 4)
	b = append(b, "data"...)
	return binary.BigEndian.AppendUint32(b, 0)
}

// TestSSHEndpoint: a POST to the SSH endpoint asks once per window for a certificate of a new Ed25519 key, loads it
// into the agent restricted to the broker's host keys and answers with the end of the window and the socket; the key
// is dropped when the window ends (PX-15…PX-17).
func TestSSHEndpoint(t *testing.T) {
	f, ca := newSSHFixture(t)
	w := f.do(http.MethodPost, sshURL("handle=web&host=WEB-01.example.org"), map[string]string{PurposeHeader: "deploy"})
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	var ans sshAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil || ans.Socket != sshSocket ||
		ans.Expires != "1970-01-01T00:17:40Z" {
		t.Fatalf("answer %s: %v", w.Body, err)
	}
	p := f.ask.params[0]
	if p.Handle != "web" || p.Hosts[0] != "web-01.example.org" || p.Mode != agent.ModeProxy || p.Purpose != "deploy" {
		t.Fatalf("asked %+v", p)
	}
	typ, err := crypto.SSHPublicKeyType(p.SSHKey)
	if err != nil || typ != crypto.SSHTypeEd25519 {
		t.Fatalf("key %q %v", typ, err)
	}
	blobs, comments := identities(t, f.p.SSHAgent())
	if len(blobs) != 1 || comments[0] != "symbolon-proxy web@web-01.example.org" {
		t.Fatalf("identities %q", comments)
	}
	info, err := crypto.ParseSSHCertBlob(blobs[0])
	if err != nil || !bytes.Equal(info.Key, p.SSHKey) {
		t.Fatalf("certificate: %v", err)
	}
	// Within the window: no new question; another host: a new question and a second key.
	f.now = f.now.Add(30 * time.Second)
	if w := f.do(http.MethodPost, sshURL("host=web-01.example.org&handle=web"), nil); w.Code != 200 ||
		f.ask.count() != 1 {
		t.Fatalf("again: %d, %d questions", w.Code, f.ask.count())
	}
	if w := f.do(http.MethodPost, sshURL("handle=web&host=web-02.example.org:2222"), nil); w.Code != 200 ||
		f.ask.count() != 2 || ca.certs != 2 {
		t.Fatalf("other host: %d", w.Code)
	}
	if blobs, _ := identities(t, f.p.SSHAgent()); len(blobs) != 2 {
		t.Fatalf("%d identities", len(blobs))
	}
	// The first window ends: its key is dropped, the second stays until its own end.
	f.now = f.now.Add(30 * time.Second)
	f.p.expire()
	if _, comments := identities(t, f.p.SSHAgent()); len(comments) != 1 ||
		comments[0] != "symbolon-proxy web@web-02.example.org:2222" {
		t.Fatalf("after the first window: %q", comments)
	}
	if len(f.p.grants) != 1 {
		t.Fatalf("expired grant kept: %d grants", len(f.p.grants))
	}
	// A sign request after the second window refreshes the agent first: refused, the key is gone, the attempt logged
	// only if a loaded key was named.
	blobs, _ = identities(t, f.p.SSHAgent())
	if ans := exchange(t, f.p.SSHAgent(), signRequest(blobs[0])); ans[0] != 5 {
		t.Fatalf("sign: %d", ans[0])
	}
	if !strings.Contains(f.logs.String(), "ssh sign") || !strings.Contains(f.logs.String(), "allowed=false") {
		t.Fatal(f.logs.String())
	}
	f.now = f.now.Add(30 * time.Second)
	if ans := exchange(t, f.p.SSHAgent(), signRequest(blobs[0])); ans[0] != 5 {
		t.Fatalf("sign: %d", ans[0])
	}
	if blobs, _ := identities(t, f.p.SSHAgent()); len(blobs) != 0 {
		t.Fatal("a key outlived its window")
	}
	// A new request after the window asks again for a new key.
	if w := f.do(http.MethodPost, sshURL("handle=web&host=web-01.example.org"), nil); w.Code != 200 ||
		f.ask.count() != 3 || bytes.Equal(f.ask.params[2].SSHKey, p.SSHKey) {
		t.Fatalf("after the window: %d", w.Code)
	}
	// The log names handle, host, key fingerprint and serial; never the certificate or a key.
	logs := f.logs.String()
	if !strings.Contains(logs, "ssh certificate") || !strings.Contains(logs, "serial=7") ||
		!strings.Contains(logs, "outcome=ssh") {
		t.Fatal(logs)
	}
	if strings.Contains(logs, "AAAA") {
		t.Fatal("key material in the log")
	}
}

// TestSSHRefusals: the SSH endpoint answers only POST /v1/ssh with exactly handle and host of a configured SSH
// secret; failed approvals are 403, 504 and 502 like the other secrets; a value that is no SSH token for the key is
// refused (PX-15, AG-21).
func TestSSHRefusals(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		mod    func(f *fixture)
		status int
	}{
		{"get", http.MethodGet, sshURL("handle=web&host=web-01.example.org"), nil, 405},
		{"other path", http.MethodPost, "http://" + SSHHost + "/v1/sshx?handle=web&host=web-01.example.org", nil, 404},
		{"no host", http.MethodPost, sshURL("handle=web"), nil, 400},
		{"no handle", http.MethodPost, sshURL("host=web-01.example.org"), nil, 400},
		{"twice", http.MethodPost, sshURL("handle=web&handle=web&host=web-01.example.org"), nil, 400},
		{"host twice", http.MethodPost, sshURL("handle=web&host=web-01.example.org&host=x.org"), nil, 400},
		{"extra", http.MethodPost, sshURL("handle=web&host=web-01.example.org&x=1"), nil, 400},
		{"bad query", http.MethodPost, sshURL("handle=web&host=%zz"), nil, 400},
		{"bad pair", http.MethodPost, sshURL("handle=web&host=web-01.example.org&%zz=1"), nil, 400},
		{"no host, other", http.MethodPost, sshURL("handle=web&x=1"), nil, 400},
		{"no handle, other", http.MethodPost, sshURL("host=web-01.example.org&x=1"), nil, 400},
		{"unknown handle", http.MethodPost, sshURL("handle=db&host=web-01.example.org"), nil, 403},
		{"http secret", http.MethodPost, sshURL("handle=forgejo&host=api.example.org"), nil, 403},
		{"other host", http.MethodPost, sshURL("handle=web&host=db-01.example.org"), nil, 403},
		{"denied", http.MethodPost, sshURL("handle=web&host=web-01.example.org"),
			func(f *fixture) { f.ask.err = agent.ErrDenied }, 403},
		{"timeout", http.MethodPost, sshURL("handle=web&host=web-01.example.org"),
			func(f *fixture) { f.ask.err = agentclient.ErrTimeout }, 504},
		{"no ssh token", http.MethodPost, sshURL("handle=web&host=web-01.example.org"),
			func(f *fixture) { f.ask.token = func([]byte) []byte { return []byte("tok-123") } }, 502},
		{"certificate of another key", http.MethodPost, sshURL("handle=web&host=web-01.example.org"),
			func(f *fixture) {
				ca := f.ask.token
				f.ask.token = func([]byte) []byte { return ca(newSSHKey().PublicBlob()) }
			}, 502},
	}
	for _, c := range cases {
		f, _ := newSSHFixture(t)
		if c.mod != nil {
			c.mod(f)
		}
		if w := f.do(c.method, c.target, nil); w.Code != c.status {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
		if blobs, _ := identities(t, f.p.SSHAgent()); len(blobs) != 0 {
			t.Errorf("%s: a key was loaded", c.name)
		}
	}
	// An unknown handle is refused as such (its hosts are not looked at).
	f, _ := newSSHFixture(t)
	if w := f.do(http.MethodPost, sshURL("handle=db&host=web-01.example.org"), nil); !strings.Contains(w.Body.String(),
		"handle not allowed") {
		t.Fatalf("unknown handle: %s", w.Body)
	}
	// The proxy token is required at the SSH endpoint too.
	r, _ := http.NewRequest(http.MethodPost, sshURL("handle=web&host=web-01.example.org"), nil)
	w := &recorder{h: http.Header{}}
	f.p.ServeHTTP(w, r)
	if w.code != http.StatusProxyAuthRequired || f.ask.count() != 0 {
		t.Fatalf("without the proxy token: %d", w.code)
	}
}

// recorder is a minimal ResponseWriter.
type recorder struct {
	h    http.Header
	code int
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(code int)        { r.code = code }

// TestSSHConfig: SSH secrets need a valid handle and hosts, never the reserved host, and handles are unique among
// all secrets; a proxy of SSH secrets only is fine and has an agent, one without has none (PX-14).
func TestSSHConfig(t *testing.T) {
	ok := Config{Token: "t", Ask: (&asker{}).ask, Confirm: (&asker{}).confirm, SSH: []SSHSecret{{Handle: "web", Hosts: []string{"a.org"}}}}
	p, err := New(ok)
	if err != nil || p.SSHAgent() == nil {
		t.Fatalf("ssh only: %v", err)
	}
	if p := newFixture(t).p; p.SSHAgent() != nil {
		t.Fatal("an agent without SSH secrets")
	}
	for name, mod := range map[string]func(*Config){
		"bad handle":    func(c *Config) { c.SSH[0].Handle = "Web" },
		"no hosts":      func(c *Config) { c.SSH[0].Hosts = nil },
		"bad host":      func(c *Config) { c.SSH[0].Hosts = []string{"a"} },
		"reserved host": func(c *Config) { c.SSH[0].Hosts = []string{SSHHost} },
		"duplicate":     func(c *Config) { c.SSH = append(c.SSH, c.SSH[0]) },
		"http duplicate": func(c *Config) {
			c.Secrets = []Secret{{Handle: "web", Hosts: []string{"b.org"}, Headers: []string{"X"}}}
		},
		"http reserved": func(c *Config) { c.Secrets = []Secret{{Handle: "x", Hosts: []string{SSHHost}, Headers: []string{"X"}}} },
	} {
		c := ok
		c.SSH = []SSHSecret{{Handle: "web", Hosts: []string{"a.org"}}}
		c.Secrets = []Secret{{Handle: "api", Hosts: []string{"c.org"}, Headers: []string{"X"}}} // not empty without SSH
		mod(&c)
		if _, err := New(c); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseSSH(t *testing.T) {
	s, err := ParseSSH("web@WEB-01.example.org,web-02.example.org:2222")
	if err != nil || s.Handle != "web" || s.Hosts[0] != "web-01.example.org" || s.Hosts[1] != "web-02.example.org:2222" {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []string{"web", "Web@a.org", "web@a", "web@" + SSHHost, "web@a.org,"} {
		if _, err := ParseSSH(bad); !errors.Is(err, ErrConfig) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	var u uids
	if u.Set("1000") != nil || u.Set("0") != nil || u.Set("x") == nil || u.Set("-1") == nil || u.String() != "[1000 0]" {
		t.Fatal(u)
	}
}

// TestSSHReloadSkips: a reload loads only the open SSH grants: not the value of an HTTP secret, not a key whose
// window ended before its timer fired.
func TestSSHReloadSkips(t *testing.T) {
	f, _ := newSSHFixture(t)
	if w := f.do("GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("forgejo")}); w.Code != 201 {
		t.Fatal(w.Code)
	}
	if w := f.do(http.MethodPost, sshURL("handle=web&host=web-01.example.org"), nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	value := f.p.grants[grantKey{handle: "forgejo"}].value
	f.now = f.now.Add(61 * time.Second)
	if w := f.do(http.MethodPost, sshURL("handle=web&host=web-02.example.org:2222"), nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, comments := identities(t, f.p.SSHAgent()); len(comments) != 1 ||
		comments[0] != "symbolon-proxy web@web-02.example.org:2222" {
		t.Fatalf("identities %q", comments)
	}
	f.p.expire() // drops and wipes the HTTP value too
	if len(value) == 0 || bytes.Count(value, []byte{0}) != len(value) {
		t.Fatalf("expired value not wiped: %q", value)
	}
}

// TestSSHOrderAndTimer: the agent lists the certificates sorted by comment; the timer of a grant drops its key at
// the end of the window without a sign request (PX-17).
func TestSSHOrderAndTimer(t *testing.T) {
	f, _ := newSSHFixture(t)
	var now atomic.Int64
	now.Store(1000)
	f.p.cfg.Now = func() time.Time { return time.Unix(now.Load(), 0) } // the timer goroutine reads it
	f.ask.window = 1
	hosts := []string{"web-04.example.org", "web-02.example.org:2222", "web-03.example.org", "web-01.example.org"}
	for _, h := range hosts {
		if w := f.do(http.MethodPost, sshURL("handle=web&host="+h), nil); w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	if _, comments := identities(t, f.p.SSHAgent()); !slices.IsSorted(comments) || len(comments) != len(hosts) {
		t.Fatalf("identities %q", comments)
	}
	now.Store(1002)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if blobs, _ := identities(t, f.p.SSHAgent()); len(blobs) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the keys outlived their window")
		}
	}
}
