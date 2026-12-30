//go:build linux || darwin

package agentsock

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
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

// shortDir returns a fresh directory with a short path (sockaddr_un limit: 104 bytes on macOS, whose TMPDIR alone has 49).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "as")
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
	exe, _ = filepath.EvalSymlinks(exe) // the kernel names the file itself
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
	l, err := listen(path, os.Getuid(), nil)
	noErr(t, err)
	defer func() { _ = l.Close() }()
	l.uids = []int{os.Getuid() + 1}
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
		l, err := listen(c.path, c.uid, nil)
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
	if _, err := listen(filepath.Join(mine, "s.sock"), os.Getuid(), nil); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("symlink at the socket path: %v", err)
	}
}

// TestListenShared: a socket for listed users (SA-27): directory 0711, socket 0666, peers of a listed UID accepted,
// others closed; without users it is Listen.
func TestListenShared(t *testing.T) {
	path := filepath.Join(shortDir(t), "proxy", "ssh.sock")
	l, err := ListenShared(path, []int{os.Getuid() + 1})
	noErr(t, err)
	dir, _ := os.Lstat(filepath.Dir(path))
	sock, _ := os.Lstat(path)
	if dir.Mode().Perm() != 0o711 || sock.Mode().Perm() != 0o666 {
		t.Fatalf("modes %v %v", dir.Mode(), sock.Mode())
	}
	c, err := net.Dial("unix", path)
	noErr(t, err)
	sc, p, err := l.Accept()
	noErr(t, err)
	_ = sc.Close()
	_ = c.Close()
	if p.UID != os.Getuid() {
		t.Fatalf("peer %+v", p)
	}
	// Only the listed users: the own UID is not among them here.
	l.uids = []int{os.Getuid() + 1, os.Getuid() + 2}
	rejected := make(chan sshagent.Peer, 1)
	l.Rejected = func(p sshagent.Peer) { rejected <- p }
	go func() { _, _, _ = l.Accept() }()
	c, err = net.Dial("unix", path)
	noErr(t, err)
	<-rejected
	_ = c.Close()
	noErr(t, l.Close())
	// Without users: Listen (0700, 0600).
	own := filepath.Join(shortDir(t), "own", "a.sock")
	l, err = ListenShared(own, nil)
	noErr(t, err)
	if sock, _ := os.Lstat(own); sock.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", sock.Mode())
	}
	noErr(t, l.Close())
	// Unsafe shared directories.
	base := shortDir(t)
	file := filepath.Join(base, "file")
	noErr(t, os.WriteFile(file, nil, 0o600))
	open := filepath.Join(base, "open")
	noErr(t, os.Mkdir(open, 0o777))
	noErr(t, os.Chmod(open, 0o777))
	group := filepath.Join(base, "group")
	noErr(t, os.Mkdir(group, 0o770))
	noErr(t, os.Chmod(group, 0o770))
	mine := filepath.Join(base, "mine")
	noErr(t, os.Mkdir(mine, 0o755))
	for name, c := range map[string]struct {
		path string
		uid  int
		want error
	}{
		"dir is a file":       {filepath.Join(file, "a.sock"), os.Getuid(), ErrUnsafe},
		"dir under a file":    {filepath.Join(file, "sub", "a.sock"), os.Getuid(), nil},
		"dir world-writable":  {filepath.Join(open, "a.sock"), os.Getuid(), ErrUnsafe},
		"dir group-writable":  {filepath.Join(group, "a.sock"), os.Getuid(), ErrUnsafe},
		"dir of another user": {filepath.Join(mine, "a.sock"), os.Getuid() + 1, ErrUnsafe},
	} {
		l, err := listen(c.path, c.uid, []int{c.uid + 1})
		if err == nil {
			_ = l.Close()
			t.Errorf("%s: listening", name)
			continue
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A directory that cannot be created fails at its own Lstat (not later at the socket).
	under := filepath.Join(file, "sub")
	var pe *fs.PathError
	if _, err := listen(filepath.Join(under, "a.sock"), os.Getuid(), []int{0}); !errors.As(err, &pe) ||
		pe.Op != "lstat" || pe.Path != under {
		t.Errorf("dir under a file: %v", err)
	}
	// A 0755 directory of the own user is fine (not writable by others).
	l, err = listen(filepath.Join(mine, "a.sock"), os.Getuid(), []int{0})
	noErr(t, err)
	noErr(t, l.Close())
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

// TestListenBrowser (BX-32): a directory that Flatpak made for a browser becomes private; one that others may write is refused.
func TestListenBrowser(t *testing.T) {
	run := shortDir(t)
	for mode, ok := range map[os.FileMode]bool{0o755: true, 0o700: true, 0o775: false, 0o757: false} {
		dir := filepath.Join(run, fmt.Sprintf("d%o", mode))
		noErr(t, os.Mkdir(dir, 0o700))
		noErr(t, os.Chmod(dir, mode))
		path := filepath.Join(dir, "browser.sock")
		l, err := ListenBrowser(path)
		if !ok {
			if !errors.Is(err, ErrUnsafe) {
				t.Errorf("mode %o: %v", mode, err)
			}
			continue
		}
		noErr(t, err)
		c, err := Dial(path)
		noErr(t, err)
		_ = c.Close()
		_ = l.Close()
	}
	file := filepath.Join(run, "file")
	noErr(t, os.WriteFile(file, nil, 0o600))
	if _, err := ListenBrowser(filepath.Join(file, "browser.sock")); err == nil {
		t.Error("a file as the directory")
	}
	l, err := ListenBrowser(filepath.Join(run, "new", "browser.sock"))
	noErr(t, err)
	_ = l.Close()
}
