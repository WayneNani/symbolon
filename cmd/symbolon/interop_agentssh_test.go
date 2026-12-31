//go:build interop

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	stdsync "sync"
	"syscall"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/internal/agentproxy"
	"github.com/WayneNani/symbolon/internal/agentsock"
)

// TestInteropAgentSSHCertificate: symbolon-proxy's SSH agent (spec/23 PX-14…PX-18) with real OpenSSH. A broker
// stand-in certifies the proxy's key for the principal deploy and names the host key of web-01; sshd trusts the CA
// (TrustedUserCAKeys, AuthorizedPrincipalsFile). ssh logs in to web-01 with the certificate; web-02 trusts the same
// CA but is not among the host keys, so the agent refuses; a listed second user sees the certificate; after the
// window the login fails.
func TestInteropAgentSSHCertificate(t *testing.T) {
	if os.Getuid() != 0 {
		t.Fatal("sshd and the second user need root (scripts/interop-ssh.sh runs the tests as root)")
	}
	dir, err := os.MkdirTemp("", "io")
	noErr(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	noErr(t, os.Chmod(dir, 0o755))
	ca, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	caPub := filepath.Join(dir, "ca.pub")
	noErr(t, os.WriteFile(caPub, []byte(ca.AuthorizedKey("ca")+"\n"), 0o644))
	trust := []string{"TrustedUserCAKeys " + caPub, "AuthorizedPrincipalsFile %s/principals"}
	web1 := startSSHD(t, dir, "web-01", "", trust...)
	web2 := startSSHD(t, dir, "web-02", "", trust...)
	for _, name := range []string{"web-01", "web-02"} {
		noErr(t, os.WriteFile(filepath.Join(dir, name, "principals"), []byte("deploy\n"), 0o644))
	}
	hostBlob, _, err := crypto.ParseSSHAuthorizedKey(web1.hostPub)
	noErr(t, err)

	// The broker stand-in: a user certificate for exactly the requested key, the host key of web-01.
	var mu stdsync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	ask := func(_ context.Context, p agent.Params, _ time.Duration, _ func(*agent.Request)) (*agent.Request, *agent.Decision, error) {
		line, err := ca.SignSSHCertificate(p.SSHKey, crypto.SSHCertSpec{Type: crypto.SSHCertUser,
			KeyID: "symbolon-broker:agent:interop:deploy-ssh", Serial: 42, Principals: []string{"deploy"},
			ValidAfter: uint64(time.Now().Unix() - 60), ValidBefore: uint64(time.Now().Unix() + 600)}) //nolint:gosec // G115
		if err != nil {
			return nil, nil, err
		}
		info, _ := crypto.ParseSSHCertificate(line)
		tok := (&agent.SSHToken{V: 1, Cert: info.Blob, Hosts: []items.SSHHostRule{{Key: hostBlob}}}).Encode()
		return &agent.Request{SSHKey: p.SSHKey}, &agent.Decision{Decision: agent.Approve, Value: tok, Window: 300}, nil
	}
	sock := filepath.Join(dir, "proxy", "ssh.sock")
	p, err := agentproxy.New(agentproxy.Config{Token: "interop", Ask: ask, Now: clock, SSHSocket: sock,
		Confirm: func(context.Context, logs.ID) error { return nil },
		SSH:     []agentproxy.SSHSecret{{Handle: "web", Hosts: []string{"web-01.example.org"}}}})
	noErr(t, err)
	l, err := agentsock.ListenShared(sock, []int{65534})
	noErr(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		agentsock.Serve(ctx, l, func(ctx context.Context, c *net.UnixConn, peer sshagent.Peer) {
			_ = p.SSHAgent().Serve(ctx, c, peer)
		})
	}()
	t.Cleanup(func() { cancel(); <-served })

	// The agent asks through the proxy's SSH endpoint.
	r := httptest.NewRequest(http.MethodPost, "http://ssh.symbolon.invalid/v1/ssh?handle=web&host=web-01.example.org", nil)
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("agent:interop")))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, r)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), sock) {
		t.Fatalf("ssh endpoint: %d %s", rec.Code, rec.Body)
	}

	sshTo := func(s *sshd, uid int) (string, string, int) {
		kh := filepath.Join(dir, "known_hosts_"+strconv.Itoa(s.port))
		noErr(t, os.WriteFile(kh, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", s.port, s.hostPub)), 0o644))
		cmd := exec.Command(tool(t, "ssh"), "-F", "/dev/null", "-o", "IdentityAgent="+sock, "-o", "UserKnownHostsFile="+kh,
			"-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-p", strconv.Itoa(s.port), "root@127.0.0.1",
			"echo", "logged-in")
		cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin:/usr/sbin"}
		if uid != 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}} //nolint:gosec // G115
		}
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.String(), errb.String(), ee.ExitCode()
		}
		noErr(t, err)
		return out.String(), errb.String(), 0
	}
	if out, errs, code := sshTo(web1, 0); code != 0 || strings.TrimSpace(out) != "logged-in" {
		t.Fatalf("login to web-01: %d %q %q", code, out, errs)
	}
	// web-02 trusts the CA, but its host key is not among the broker's: the agent does not sign.
	if out, errs, code := sshTo(web2, 0); code == 0 || strings.Contains(out, "logged-in") {
		t.Fatalf("login to web-02: %d %q %q", code, out, errs)
	}
	// The listed second user (65534) lists the certificate; ssh-add -L shows the certificate type.
	add := exec.Command(tool(t, "ssh-add"), "-L")
	add.Env = []string{"SSH_AUTH_SOCK=" + sock, "PATH=/usr/bin:/bin"}
	add.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if out, err := add.CombinedOutput(); err != nil || !strings.HasPrefix(string(out), crypto.SSHTypeEd25519Cert+" ") {
		t.Fatalf("ssh-add -L as 65534: %v %s", err, out)
	}
	// After the window the key is gone: the login fails.
	mu.Lock()
	now = now.Add(301 * time.Second)
	mu.Unlock()
	if out, errs, code := sshTo(web1, 0); code == 0 || strings.Contains(out, "logged-in") {
		t.Fatalf("login after the window: %d %q %q", code, out, errs)
	}
}
