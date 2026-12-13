//go:build interop

package main

// Interop tests of the SSH agent with real OpenSSH and Git (spec/09 §8). Not part of `make test`: build tag
// "interop", run by scripts/interop-ssh.sh (as root: sshd, and the peer check with a second user). The agent runs
// in this process against the in-memory server of the other CLI tests.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// tool returns the path of a required program; a missing one fails the test (the job must not pass silently).
func tool(t *testing.T, name string) string {
	t.Helper()
	for _, dir := range []string{"", "/usr/sbin/", "/usr/bin/"} {
		if p, err := exec.LookPath(dir + name); err == nil {
			return p
		}
	}
	t.Fatalf("%s not found", name)
	return ""
}

// interopAgent is an account with one key loaded into a running agent.
type interopAgent struct {
	*runningAgent
	a    *cli
	line string // authorized_keys line of the loaded key
	dir  string // scratch directory (also HOME of the tools)
}

func newInteropAgent(t *testing.T, load ...string) *interopAgent {
	t.Helper()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	line := keyLine(t, a.must("", "ssh-key", "generate", "--title", "laptop", "--comment", "interop@example.org"))
	a.must("", append([]string{"ssh-key", "load", "laptop"}, load...)...)
	dir, err := os.MkdirTemp("", "io")
	noErr(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	noErr(t, os.Chmod(dir, 0o755))
	return &interopAgent{runningAgent: startAgent(t, a, nil), a: a, line: line, dir: dir}
}

// run runs a tool with the agent's socket and a scratch HOME; it returns stdout, stderr and the exit code.
func (ia *interopAgent) run(t *testing.T, stdin string, name string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(tool(t, name), args...)
	cmd.Env = []string{"SSH_AUTH_SOCK=" + ia.path, "HOME=" + ia.dir, "PATH=/usr/bin:/bin:/usr/sbin"}
	cmd.Dir = ia.dir
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out.String(), errb.String(), code
}

func (ia *interopAgent) write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(ia.dir, name)
	noErr(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

func TestInteropSSHAdd(t *testing.T) {
	ia := newInteropAgent(t, "--no-confirm")
	out, errs, code := ia.run(t, "", "ssh-add", "-L")
	if code != 0 || strings.TrimSpace(out) != ia.line {
		t.Fatalf("ssh-add -L: %d %q %q, want %q", code, out, errs, ia.line)
	}
	if _, _, code := ia.run(t, "", "ssh-add", "-D"); code == 0 {
		t.Fatal("ssh-add -D succeeded on a read-only agent")
	}
	ia.stop()
}

func TestInteropSSHKeygenSign(t *testing.T) {
	ia := newInteropAgent(t, "--no-confirm", "--namespace", "git")
	pub := ia.write(t, "key.pub", ia.line+"\n")
	msg := ia.write(t, "msg", "signed by the Symbolon agent\n")
	if _, errs, code := ia.run(t, "", "ssh-keygen", "-Y", "sign", "-f", pub, "-n", "git", msg); code != 0 {
		t.Fatalf("sign: %s", errs)
	}
	allowed := ia.write(t, "allowed", `interop@example.org namespaces="git" `+ia.line+"\n")
	out, errs, code := ia.run(t, "signed by the Symbolon agent\n", "ssh-keygen", "-Y", "verify", "-f", allowed,
		"-I", "interop@example.org", "-n", "git", "-s", msg+".sig")
	if code != 0 || !strings.Contains(out+errs, "Good") {
		t.Fatalf("verify: %d %q %q", code, out, errs)
	}
	noErr(t, os.Remove(msg+".sig"))
	if _, _, code := ia.run(t, "", "ssh-keygen", "-Y", "sign", "-f", pub, "-n", "file", msg); code == 0 {
		t.Fatal("signature in a namespace that is not allowed")
	}
	ia.stop()
}

// sshd is an unprivileged-port sshd on 127.0.0.1 with its own host key and authorized_keys.
type sshd struct {
	port    int
	hostPub string
	cmd     *exec.Cmd
}

// extra lines go into sshd_config (%s is the server's directory).
func startSSHD(t *testing.T, dir, name, authorized string, extra ...string) *sshd {
	t.Helper()
	d := filepath.Join(dir, name)
	noErr(t, os.MkdirAll(d, 0o755))
	host := filepath.Join(d, "host")
	if out, err := exec.Command(tool(t, "ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f", host).CombinedOutput(); err != nil {
		t.Fatalf("host key: %v %s", err, out)
	}
	hostPub, err := os.ReadFile(host + ".pub")
	noErr(t, err)
	noErr(t, os.WriteFile(filepath.Join(d, "authorized_keys"), []byte(authorized), 0o644))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	noErr(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	cfg := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s/pid\nAuthorizedKeysFile %s/authorized_keys\n"+
		"StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"+
		"PermitRootLogin prohibit-password\nAllowAgentForwarding yes\nLogLevel VERBOSE\n", port, host, d, d)
	for _, e := range extra {
		cfg += strings.ReplaceAll(e, "%s", d) + "\n"
	}
	conf := filepath.Join(d, "sshd_config")
	noErr(t, os.WriteFile(conf, []byte(cfg), 0o644))
	cmd := exec.Command(tool(t, "sshd"), "-D", "-e", "-f", conf)
	stderr, err := cmd.StderrPipe()
	noErr(t, err)
	noErr(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	sc := bufio.NewScanner(stderr)
	for sc.Scan() { // sshd -e reports readiness on stderr
		if strings.Contains(sc.Text(), "Server listening on 127.0.0.1") {
			go func() { _, _ = io.Copy(io.Discard, stderr) }()
			return &sshd{port: port, hostPub: strings.TrimSpace(string(hostPub)), cmd: cmd}
		}
	}
	t.Fatal("sshd did not start")
	return nil
}

// ssh runs ssh to the server with the agent only (no files of the user).
func (ia *interopAgent) ssh(t *testing.T, s *sshd, extra ...string) (string, string, int) {
	t.Helper()
	kh := ia.write(t, "known_hosts_"+strconv.Itoa(s.port), fmt.Sprintf("[127.0.0.1]:%d %s\n", s.port, s.hostPub))
	args := append([]string{"-F", "/dev/null", "-o", "IdentityAgent=" + ia.path, "-o", "UserKnownHostsFile=" + kh,
		"-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "PubkeyAuthentication=yes",
		"-p", strconv.Itoa(s.port)}, extra...)
	return ia.run(t, "", "ssh", args...)
}

func TestInteropSSHLogin(t *testing.T) {
	ia := newInteropAgent(t, "--no-confirm")
	user := os.Getenv("USER")
	if user == "" {
		user = "root"
	}
	s := startSSHD(t, ia.dir, "web-01", ia.line+"\n")
	out, errs, code := ia.ssh(t, s, user+"@127.0.0.1", "echo", "logged-in")
	if code != 0 || strings.TrimSpace(out) != "logged-in" {
		t.Fatalf("login: %d %q %q", code, out, errs)
	}
	ia.stop()
	log := ia.a.must("", "ssh-key", "log")
	if !strings.Contains(log, "login as "+user+" to SHA256:") || !strings.Contains(log, "allowed") {
		t.Fatalf("log %q", log)
	}

	// A key restricted to another host is not offered to this one.
	other := startSSHD(t, ia.dir, "db-01", ia.line+"\n")
	hostFile := ia.write(t, "db-01.pub", other.hostPub+"\n")
	ia.a.must("", "ssh-key", "load", "laptop", "--no-confirm", "--host", hostFile)
	ia.runningAgent = startAgent(t, ia.a, nil)
	if _, errs, code := ia.ssh(t, s, user+"@127.0.0.1", "true"); code == 0 {
		t.Fatalf("restricted key logged in elsewhere: %q", errs)
	}
	if out, errs, code := ia.ssh(t, other, user+"@127.0.0.1", "echo", "ok"); code != 0 || strings.TrimSpace(out) != "ok" {
		t.Fatalf("restricted key at its host: %d %q", code, errs)
	}
	ia.stop()
}

// raw sends bytes on a new connection and returns what comes back until the agent closes it or answers once.
func rawExchange(t *testing.T, path string, in []byte) []byte {
	t.Helper()
	c, err := net.Dial("unix", path)
	noErr(t, err)
	defer func() { _ = c.Close() }()
	_, _ = c.Write(in)
	if cw, ok := c.(*net.UnixConn); ok {
		_ = cw.CloseWrite()
	}
	b, _ := io.ReadAll(c)
	return b
}

func TestInteropMaliciousClients(t *testing.T) {
	ia := newInteropAgent(t, "--no-confirm")
	frame := func(typ byte, body []byte) []byte {
		return append(append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+1)), typ), body...)
	}
	failure := frame(5, nil)
	cases := map[string]struct {
		in   []byte
		want []byte
	}{
		"oversized":     {binary.BigEndian.AppendUint32(nil, 256<<10+1), nil},
		"zero length":   {binary.BigEndian.AppendUint32(nil, 0), nil},
		"truncated":     {append(binary.BigEndian.AppendUint32(nil, 100), 11), nil},
		"unknown type":  {frame(200, nil), failure},
		"add identity":  {frame(17, []byte("ssh-ed25519")), failure},
		"remove all":    {frame(19, nil), failure},
		"lock":          {frame(22, []byte{0, 0, 0, 1, 'x'}), failure},
		"bad sign":      {frame(13, []byte{0, 0, 0, 9}), failure},
		"unknown ext":   {frame(27, []byte{0, 0, 0, 1, 'x'}), frame(28, nil)},
		"many messages": {bytes.Repeat(frame(200, nil), 1000), bytes.Repeat(failure, 1000)},
	}
	for name, c := range cases {
		got := rawExchange(t, ia.path, c.in)
		if !bytes.Equal(got, c.want) {
			t.Errorf("%s: %x, want %x", name, got, c.want)
		}
	}
	// More than 64 connections: the extra one is closed at once, the agent keeps serving.
	var conns []net.Conn
	for range 64 {
		c, err := net.Dial("unix", ia.path)
		noErr(t, err)
		conns = append(conns, c)
	}
	// The 64 idle connections are being served once each answers a request.
	for _, c := range conns {
		_, err := c.Write(frame(200, nil))
		noErr(t, err)
		buf := make([]byte, len(failure))
		_, err = io.ReadFull(c, buf)
		noErr(t, err)
	}
	if got := rawExchange(t, ia.path, frame(11, nil)); len(got) != 0 {
		t.Fatalf("65th connection answered: %x", got)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if out, _, code := ia.run(t, "", "ssh-add", "-L"); code != 0 || strings.TrimSpace(out) != ia.line {
		t.Fatalf("agent after the attacks: %d %q", code, out)
	}
	ia.stop()
}

// TestInteropPeerOtherUser: a process of another user cannot use the agent even if the socket's permissions were
// opened up (SA-10, SO_PEERCRED). Needs root to run ssh-add as another user.
func TestInteropPeerOtherUser(t *testing.T) {
	if os.Getuid() != 0 {
		t.Fatal("the peer check needs root (scripts/interop-ssh.sh runs the tests as root)")
	}
	ia := newInteropAgent(t, "--no-confirm")
	noErr(t, os.Chmod(filepath.Dir(ia.path), 0o755))
	noErr(t, os.Chmod(filepath.Dir(filepath.Dir(ia.path)), 0o755))
	noErr(t, os.Chmod(ia.path, 0o666))
	cmd := exec.Command(tool(t, "ssh-add"), "-L")
	cmd.Env = []string{"SSH_AUTH_SOCK=" + ia.path, "PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("another user listed the keys: %s", out)
	}
	if strings.Contains(string(out), "ssh-ed25519") {
		t.Fatalf("key leaked to another user: %s", out)
	}
	ia.stop()
	if !strings.Contains(ia.errb.String(), "refused a connection of user 65534") {
		t.Fatalf("no notice: %q", ia.errb.String())
	}
}

// TestInteropForwarding: `ssh -A` to web-01 and from there to db-01 (two sshd instances). A key without
// --allow-forwarding is not offered on the forwarded connection (SA-13); with it the second hop logs in.
func TestInteropForwarding(t *testing.T) {
	ia := newInteropAgent(t, "--no-confirm")
	user := os.Getenv("USER")
	if user == "" {
		user = "root"
	}
	web := startSSHD(t, ia.dir, "web-01", ia.line+"\n")
	db := startSSHD(t, ia.dir, "db-01", ia.line+"\n")
	kh2 := ia.write(t, "known_hosts_db", fmt.Sprintf("[127.0.0.1]:%d %s\n", db.port, db.hostPub))
	inner := fmt.Sprintf("ssh -F /dev/null -o UserKnownHostsFile=%s -o StrictHostKeyChecking=yes -o BatchMode=yes "+
		"-p %d %s@127.0.0.1 echo hop2", kh2, db.port, user)
	out, errs, code := ia.ssh(t, web, "-A", user+"@127.0.0.1", inner)
	if code == 0 || strings.Contains(out, "hop2") {
		t.Fatalf("forwarded use of a key without forwarding: %d %q %q", code, out, errs)
	}
	ia.stop()
	ia.a.must("", "ssh-key", "load", "laptop", "--no-confirm", "--allow-forwarding")
	ia.runningAgent = startAgent(t, ia.a, nil)
	out, errs, code = ia.ssh(t, web, "-A", user+"@127.0.0.1", inner)
	if code != 0 || strings.TrimSpace(out) != "hop2" {
		t.Fatalf("allowed forwarding: %d %q %q", code, out, errs)
	}
	ia.stop()
}

// runReal runs a CLI command of the agent's account with the real exec (git) and HOME in the scratch directory.
func (ia *interopAgent) runReal(t *testing.T, args ...string) string {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	e := ia.a.env("", out, errb)
	base := e.getenv
	e.getenv = func(k string) string {
		switch k {
		case "HOME":
			return ia.dir
		case "XDG_CONFIG_HOME":
			return filepath.Join(ia.dir, ".config")
		}
		return base(k)
	}
	e.exec = execChild
	e.environ = func() []string { return []string{"HOME=" + ia.dir, "PATH=/usr/bin:/bin"} }
	if code := run(t.Context(), args, e); code != 0 {
		t.Fatalf("symbolon %v: %d %s", args, code, errb.String())
	}
	return out.String()
}

// TestInteropGitSign: ssh git-setup, then git commit -S and git verify-commit with gpg.format=ssh (SA-22).
func TestInteropGitSign(t *testing.T) {
	ia := newInteropAgent(t, "--no-confirm")
	ia.stop()
	git := func(args ...string) (string, string, int) { return ia.run(t, "", "git", args...) }
	if _, errs, code := git("config", "--global", "user.email", "interop@example.org"); code != 0 {
		t.Fatal(errs)
	}
	_, _, _ = git("config", "--global", "user.name", "Interop")
	out := ia.runReal(t, "ssh", "git-setup", "laptop")
	if !strings.Contains(out, "gpg.format = ssh") {
		t.Fatalf("git-setup: %q", out)
	}
	ia.runningAgent = startAgent(t, ia.a, nil)
	repo := filepath.Join(ia.dir, "repo")
	if _, errs, code := git("init", "-q", repo); code != 0 {
		t.Fatal(errs)
	}
	if _, errs, code := git("-C", repo, "commit", "-q", "--allow-empty", "-S", "-m", "signed by the agent"); code != 0 {
		t.Fatalf("commit -S: %s", errs)
	}
	out, errs, code := git("-C", repo, "verify-commit", "-v", "HEAD")
	if code != 0 || !strings.Contains(out+errs, `Good "git" signature for interop@example.org`) {
		t.Fatalf("verify-commit: %d %q %q", code, out, errs)
	}
	ia.stop()
	// Without the agent, git cannot sign.
	if _, _, code := git("-C", repo, "commit", "-q", "--allow-empty", "-S", "-m", "no agent"); code == 0 {
		t.Fatal("signed without the agent")
	}
}
