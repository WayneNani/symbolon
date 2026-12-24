package agentproxy_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/internal/agentproxy"
	"github.com/WayneNani/symbolon/internal/broker"
	"github.com/WayneNani/symbolon/internal/machinehost"
	"github.com/WayneNani/symbolon/testing/harness/agentworld"
)

// brokerVault serves the broker's vault: the policy and the SSH CA key.
type brokerVault struct{ secrets []machine.Secret }

func (v brokerVault) Vault(context.Context, string) (machinehost.Vault, error) {
	return machinehost.Vault{Secrets: v.secrets}, nil
}

// agentIdentities asks the agent at path for its identities (raw protocol: x/crypto/ssh/agent is not used,
// .golangci.yml) and returns the blobs.
func agentIdentities(t *testing.T, path string) [][]byte {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte{0, 0, 0, 1, 11}); err != nil {
		t.Fatal(err)
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, binary.BigEndian.Uint32(h[:]))
	if _, err := io.ReadFull(c, msg); err != nil || msg[0] != 12 {
		t.Fatalf("identities: %v", err)
	}
	rest := msg[5:]
	var blobs [][]byte
	for range binary.BigEndian.Uint32(msg[1:5]) {
		for i := range 2 {
			n := binary.BigEndian.Uint32(rest)
			if i == 0 {
				blobs = append(blobs, rest[4:4+n])
			}
			rest = rest[4+n:]
		}
	}
	return blobs
}

// TestSSHEndToEnd: the agent asks symbolon-proxy (Main) for an SSH certificate through its HTTP endpoint; the owner's
// device approves the request with the proxy's fresh key; symbolon-broker opens the grant through its machine and
// certifies exactly that key with its CA; the proxy loads the certificate into its SSH agent at --ssh-socket, where
// an SSH client finds it. The private key never leaves the proxy (spec/23 AG-20…AG-22, PX-14…PX-18; 22 BR-42).
func TestSSHEndToEnd(t *testing.T) {
	w := agentworld.New(t)
	w.Clock = uint64(time.Now().Unix())
	home := t.TempDir()
	platform := bytes.Repeat([]byte{0x32}, 32)
	if err := os.WriteFile(filepath.Join(home, "platform-secret"), platform, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "machine"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := w.NewAgentIn(sync.FileStore{Dir: filepath.Join(home, "machine")}, platform)
	br := w.NewAgent() // the broker's machine
	kid := br.Machine.Identity().Keys().Kid()
	a.Register("claude-ci", items.AgentSecret{Handle: "web", Hosts: []string{"web-01.example.org"}, Window: 300,
		Broker: &items.AgentBroker{Machine: items.ID(br.ID()), Kid: kid[:], Role: "deploy-ssh", SSH: true}})

	// The broker: an SSH CA and an agent role of kind ssh for web-01 (its host key).
	ca, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	hostKey, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	policy, _ := json.Marshal(map[string]any{"v": 1, "audience": "symbolon-broker",
		"ssh_cas": []any{map[string]any{"name": "prod", "key": "symbolon://broker/ssh-ca"}},
		"agent_roles": []any{map[string]any{"name": "deploy-ssh", "ttl": "10m", "ssh": map[string]any{"ca": "prod",
			"principals": []string{"deploy"}, "force_command": "timeout 600 /usr/bin/deploy",
			"hosts": []any{map[string]any{"name": "web-01.example.org", "keys": []string{hostKey.AuthorizedKey("")}}}}}}})
	vault := brokerVault{secrets: []machine.Secret{
		{Item: logs.ID{1}, Name: "policy", Fields: []machine.Field{{Kind: items.KindAPIKey, Value: string(policy)}}},
		{Item: logs.ID{2}, Name: "ssh-ca", Fields: []machine.Field{{Kind: items.KindSSHPrivateKey,
			Value: ca.MarshalOpenSSH("ca", nil)}}},
	}}
	bnow := func() time.Time { return time.Unix(int64(w.Clock), 0) }
	ref, _ := machine.ParseRef("symbolon://broker/policy")
	self := machinehost.NewMachineSource(br.Machine, func(context.Context) (sync.Transport, error) { return br.Session(), nil },
		0, bnow)
	b := &broker.Broker{Source: vault, Self: self, PolicyRef: ref, Now: bnow, Start: bnow().Add(-time.Hour),
		Replay: &broker.ReplayCache{}, Rates: &broker.RoleRates{}}
	if err := b.RefreshPolicy(w.Ctx); err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	bsrv := httptest.NewServer(broker.NewHandler(b, broker.NewAudit(bnow, nil, &audit), slog.New(slog.DiscardHandler),
		bnow))
	defer bsrv.Close()

	// symbolon-proxy with the SSH secret and its agent socket.
	sock := filepath.Join(shortDir(t), "p", "ssh.sock")
	out, logbuf := &syncBuffer{}, &syncBuffer{}
	tokenFile := filepath.Join(t.TempDir(), "http_proxy")
	started := make(chan string, 1)
	ctx, cancel := context.WithCancel(w.Ctx)
	done := make(chan int, 1)
	go func() {
		done <- agentproxy.Main(ctx, []string{"--home", home, "--listen", "127.0.0.1:0", "--ssh",
			"web@web-01.example.org", "--ssh-socket", sock, "--broker", bsrv.URL, "--token-file", tokenFile},
			agentproxy.Env{Getenv: func(string) string { return "" }, Stdout: out, Stderr: logbuf, Now: time.Now,
				Poll: 5 * time.Millisecond, Started: func(addr string) { started <- addr },
				Dial: func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (agentclient.Transport, error) {
					return a.Session(), nil
				}})
	}()
	<-started
	if !strings.Contains(out.String(), "ssh web: POST http://ssh.symbolon.invalid/v1/ssh?handle=web&host=HOST") {
		t.Fatal(out.String())
	}
	line, _ := os.ReadFile(tokenFile)
	pu, err := url.Parse(regexp.MustCompile(`http://\S+`).FindString(string(line)))
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 20 * time.Second}
	type answer struct {
		code int
		body []byte
		err  error
	}
	ask := func() answer {
		res := make(chan answer, 1)
		go func() {
			r, err := hc.Post("http://ssh.symbolon.invalid/v1/ssh?handle=web&host=web-01.example.org", "", nil)
			if err != nil {
				res <- answer{err: err}
				return
			}
			body, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			res <- answer{code: r.StatusCode, body: body}
		}()
		for {
			select {
			case got := <-res:
				return got
			case <-time.After(5 * time.Millisecond):
				w.DecideAll(true)
			}
		}
	}
	got := ask()
	var ans struct{ Expires, Socket string }
	if got.err != nil || got.code != 200 || json.Unmarshal(got.body, &ans) != nil || ans.Socket != sock {
		t.Fatalf("answer: %d %s %v", got.code, got.body, got.err)
	}
	blobs := agentIdentities(t, sock)
	if len(blobs) != 1 {
		t.Fatalf("%d identities", len(blobs))
	}
	info, err := crypto.ParseSSHCertBlob(blobs[0])
	if err != nil || info.Type != crypto.SSHCertUser || len(info.Principals) != 1 || info.Principals[0] != "deploy" ||
		!strings.HasPrefix(info.KeyID, "symbolon-broker:agent:") || !strings.HasSuffix(info.KeyID, ":deploy-ssh") ||
		info.CriticalOptions["force-command"] != "timeout 600 /usr/bin/deploy" ||
		!bytes.Equal(info.CA, ca.PublicBlob()) {
		t.Fatalf("certificate: %v %+v", err, info)
	}
	// Within the window the agent asks again without a question to the human.
	if got := ask(); got.code != 200 || len(w.Views()) != 0 {
		t.Fatalf("again: %d", got.code)
	}
	if !strings.Contains(audit.String(), `"kind":"agent"`) || !strings.Contains(audit.String(), `"serial"`) {
		t.Fatal(audit.String())
	}
	// ssh-keygen reads the certificate (OpenSSH interop of the minted format).
	if kg, err := exec.LookPath("ssh-keygen"); err == nil {
		certFile := filepath.Join(t.TempDir(), "id-cert.pub")
		if err := os.WriteFile(certFile, []byte(info.Line()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := exec.Command(kg, "-L", "-f", certFile).CombinedOutput()
		if err != nil || !strings.Contains(string(l), "user certificate") ||
			!strings.Contains(string(l), `Key ID: "`+info.KeyID+`"`) ||
			!strings.Contains(string(l), "force-command timeout 600 /usr/bin/deploy") {
			t.Fatalf("ssh-keygen -L: %v %s", err, l)
		}
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d: %s", code, logbuf.String())
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Fatal("socket left after exit")
	}
	if l := logbuf.String(); strings.Contains(l, base64.StdEncoding.EncodeToString(blobs[0])[:40]) ||
		strings.Contains(l, "PRIVATE KEY") || !strings.Contains(l, `"msg":"ssh certificate"`) {
		t.Fatalf("log: %s", l)
	}
}
