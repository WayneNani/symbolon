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
