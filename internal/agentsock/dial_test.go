//go:build linux || darwin

package agentsock

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/sshagent"
)

func TestDial(t *testing.T) {
	path := filepath.Join(shortDir(t), "symbolon", "browser.sock")
	if _, err := Dial(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no directory: %v", err)
	}
	l, err := Listen(path)
	noErr(t, err)
	defer func() { _ = l.Close() }()
	c, err := Dial(path)
	noErr(t, err)
	_ = c.Close()
	// A server of another user (simulated: the dialler claims another uid) is refused after the connection.
	if _, err := dial(path, os.Getuid()+1, peerOf); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("other directory owner: %v", err)
	}
	foreign := func(*net.UnixConn) (sshagent.Peer, error) { return sshagent.Peer{UID: os.Getuid() + 1}, nil }
	if _, err := dial(path, os.Getuid(), foreign); !errors.Is(err, ErrPeer) {
		t.Fatalf("server of another user: %v", err)
	}
	broken := func(*net.UnixConn) (sshagent.Peer, error) { return sshagent.Peer{}, errors.New("no credentials") }
	if _, err := dial(path, os.Getuid(), broken); err == nil {
		t.Fatal("peer without credentials")
	}
	// Nobody listening.
	other := filepath.Join(filepath.Dir(path), "none.sock")
	if _, err := Dial(other); err == nil {
		t.Fatal("dial without a listener")
	}
	// A directory with a wider mode is refused before connecting.
	noErr(t, os.Chmod(filepath.Dir(path), 0o750))
	defer func() { _ = os.Chmod(filepath.Dir(path), 0o700) }()
	if _, err := Dial(path); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("open directory: %v", err)
	}
}

func TestDialPeerCheck(t *testing.T) {
	// The peer check itself: a connection whose peer has the own uid passes, the uid comparison fails for others.
	path := filepath.Join(shortDir(t), "symbolon", "browser.sock")
	l, err := Listen(path)
	noErr(t, err)
	defer func() { _ = l.Close() }()
	dir := filepath.Dir(path)
	fi, _ := os.Lstat(dir)
	if err := privateInfo(fi, os.Getuid(), dir); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(ErrPeer, ErrUnsafe) {
		t.Fatal("ErrPeer is not ErrUnsafe")
	}
}

// TestDialBrowser: the host finds the app as a package and as a Flatpak, the package first, also in a browser's Flatpak.
func TestDialBrowser(t *testing.T) {
	run := shortDir(t)
	env := func(k string) string {
		return map[string]string{"XDG_RUNTIME_DIR": run, "HOME": run,
			"FLATPAK_ID": "org.example.Browser"}[k]
	}
	reach := func(goos, want string) {
		t.Helper()
		c, err := DialBrowser(env, goos)
		if want == "" {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: %v", goos, err)
			}
			return
		}
		noErr(t, err)
		defer func() { _ = c.Close() }()
		if got := c.RemoteAddr().String(); got != want {
			t.Fatalf("%s: reached %s, want %s", goos, got, want)
		}
	}
	listen := func(path string) string {
		t.Helper()
		noErr(t, os.MkdirAll(filepath.Dir(filepath.Dir(path)), 0o700))
		l, err := Listen(path)
		noErr(t, err)
		t.Cleanup(func() { _ = l.Close() })
		return path
	}
	reach("linux", "")
	flatpak := listen(filepath.Join(run, "app", "space.symbolon.Desktop", "symbolon-browser", "browser.sock"))
	reach("linux", flatpak)
	reach("darwin", "") // no Flatpak there
	reach("linux", listen(filepath.Join(run, "symbolon-browser", "browser.sock")))
	if _, err := DialBrowser(env, "windows"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("windows: %v", err)
	}
}
