//go:build linux

package agentsock

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/internal/agentsock/sysdep"
)

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// shortDir returns a fresh directory with a short path (sockaddr_un limit).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "as")
	noErr(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func TestListenAccept(t *testing.T) {
	path := filepath.Join(shortDir(t), "symbolon", "ssh-agent.sock")
	l, err := Listen(path)
	noErr(t, err)
	dir, _ := os.Lstat(filepath.Dir(path))
	sock, _ := os.Lstat(path)
	if dir.Mode().Perm() != 0o700 || sock.Mode().Perm() != 0o600 || sock.Mode().Type() != os.ModeSocket {
		t.Fatalf("modes %v %v", dir.Mode(), sock.Mode())
	}
	c, err := net.Dial("unix", path)
	noErr(t, err)
	defer func() { _ = c.Close() }()
	sc, p, err := l.Accept()
	noErr(t, err)
	_ = sc.Close()
	exe, _ := os.Executable()
	if p.UID != os.Getuid() || p.PID != os.Getpid() || p.Program != exe {
		t.Fatalf("peer %+v", p)
	}
	// A second agent on the same path stops; after Close the socket is gone.
	if _, err := Listen(path); !errors.Is(err, ErrRunning) {
		t.Fatalf("second listener: %v", err)
	}
	noErr(t, l.Close())
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("socket left behind")
	}
	if _, _, err := l.Accept(); err == nil {
		t.Fatal("accept on a closed listener")
	}
}

// TestPeerOfAnotherUser: a connection whose peer UID differs is closed without an answer. The listener is given
// another expected UID (a second real user runs in the interop job, scripts/interop-ssh.sh).
func TestPeerOfAnotherUser(t *testing.T) {
	path := filepath.Join(shortDir(t), "s", "a.sock")
	l, err := listen(path, os.Getuid())
	noErr(t, err)
	defer func() { _ = l.Close() }()
	l.uid = os.Getuid() + 1
	rejected := make(chan sshagent.Peer, 1)
	l.Rejected = func(p sshagent.Peer) { rejected <- p }
	done := make(chan error, 1)
	go func() {
		_, _, err := l.Accept()
		done <- err
	}()
	c, err := net.Dial("unix", path)
	noErr(t, err)
	if p := <-rejected; p.UID != os.Getuid() {
		t.Fatalf("rejected peer %+v", p)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("rejected connection: %v", err)
	}
	_ = c.Close()
	// Without a callback the rejection is silent.
	(&Listener{}).reject(sshagent.Peer{})
	_ = l.Close()
	if err := <-done; err == nil {
		t.Fatal("accept after close")
	}
}

func TestUnsafePaths(t *testing.T) {
	base := shortDir(t)
	file := filepath.Join(base, "file")
	noErr(t, os.WriteFile(file, nil, 0o600))
	open := filepath.Join(base, "open")
	noErr(t, os.Mkdir(open, 0o755))
	link := filepath.Join(base, "link")
	noErr(t, os.Symlink(open, link))
	mine := filepath.Join(base, "mine")
	noErr(t, os.Mkdir(mine, 0o700))
	noErr(t, os.WriteFile(filepath.Join(mine, "regular"), nil, 0o600))
	for name, c := range map[string]struct {
		path string
		uid  int
		want error
	}{
		"dir is a file":       {filepath.Join(file, "a.sock"), os.Getuid(), nil},
		"dir mode 0755":       {filepath.Join(open, "a.sock"), os.Getuid(), ErrUnsafe},
		"dir is a symlink":    {filepath.Join(link, "a.sock"), os.Getuid(), ErrUnsafe},
		"dir of another user": {filepath.Join(mine, "a.sock"), os.Getuid() + 1, ErrUnsafe},
		"path is a file":      {filepath.Join(mine, "regular"), os.Getuid(), ErrUnsafe},
		"path too long":       {filepath.Join(mine, strings.Repeat("x", 120)), os.Getuid(), nil},
		"dir under a file":    {filepath.Join(file, "sub", "a.sock"), os.Getuid(), nil},
		"name too long":       {filepath.Join(mine, strings.Repeat("n", 300)), os.Getuid(), nil},
	} {
		l, err := listen(c.path, c.uid)
		if err == nil {
			_ = l.Close()
			t.Errorf("%s: listening", name)
			continue
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A symlink at the socket path itself is no socket.
	noErr(t, os.Symlink(filepath.Join(mine, "regular"), filepath.Join(mine, "s.sock")))
	if _, err := listen(filepath.Join(mine, "s.sock"), os.Getuid()); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("symlink at the socket path: %v", err)
	}
}

func TestStaleSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "s", "a.sock")
	noErr(t, os.Mkdir(filepath.Dir(path), 0o700))
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	noErr(t, err)
	ln.SetUnlinkOnClose(false)
	noErr(t, ln.Close()) // the socket file stays, nobody answers
	l, err := Listen(path)
	noErr(t, err)
	noErr(t, l.Close())
}

func TestPeerOfClosedConn(t *testing.T) {
	path := filepath.Join(shortDir(t), "s", "a.sock")
	l, err := Listen(path)
	noErr(t, err)
	defer func() { _ = l.Close() }()
	c, err := net.Dial("unix", path)
	noErr(t, err)
	defer func() { _ = c.Close() }()
	sc, _, err := l.Accept()
	noErr(t, err)
	_ = sc.Close()
	if _, err := peerOf(sc); err == nil {
		t.Fatal("peer of a closed connection")
	}
}

func TestHarden(t *testing.T) {
	noErr(t, Harden())
	if ok, err := sysdep.Hardened(); err != nil || !ok {
		t.Fatalf("not hardened: %v", err)
	}
}
