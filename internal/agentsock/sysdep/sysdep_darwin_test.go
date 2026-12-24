//go:build darwin

package sysdep

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestPeerCred names the user, the process and the program at the other end; an unknown process has no program.
func TestPeerCred(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	cmd := exec.Command("/usr/bin/nc", "-U", path)
	in, err := cmd.StdinPipe() // keeps nc running
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close(); _ = cmd.Wait() }()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Control(func(fd uintptr) {
		uid, pid, program, err := PeerCred(int(fd))
		if err != nil || uid != os.Getuid() || pid != cmd.Process.Pid || program != "/usr/bin/nc" {
			t.Errorf("uid %d, pid %d, program %q, %v", uid, pid, program, err)
		}
	})
	if p := executable(1 << 30); p != "" {
		t.Errorf("unknown process: %q", p)
	}
}
