package agentsock

import (
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/WayneNani/symbolon/core/sshagent"
)

// ErrPeer reports a socket whose server runs as another user.
var ErrPeer = fmt.Errorf("%w: the socket is served by another user", ErrUnsafe)

// Dial connects to a socket of the own user (spec/14 BX-4, BX-31): the directory of path must be a directory of this
// user with mode 0700 (not a symlink, never created here), and the process serving the socket must run as this
// user (SO_PEERCRED, getpeereid).
func Dial(path string) (*net.UnixConn, error) {
	return dial(path, os.Getuid(), peerOf)
}

// DialBrowser connects the browser's host to the desktop app (spec/14 BX-4). The host never runs in the sandbox of
// the app's Flatpak: FLATPAK_ID, if set, is the browser's (BX-32) and does not count, and on Linux it tries the socket of
// the app's Flatpak too when none answers at BrowserPath.
func DialBrowser(getenv func(string) string, goos string) (*net.UnixConn, error) {
	path, err := BrowserPath(func(key string) string {
		if key == "FLATPAK_ID" {
			return ""
		}
		return getenv(key)
	}, goos)
	if err != nil {
		return nil, err
	}
	c, err := Dial(path)
	if err == nil {
		return c, nil
	}
	switch goos {
	case "linux":
		return Dial(filepath.Join(getenv("XDG_RUNTIME_DIR"), "app", FlatpakApp, BrowserDir, "browser.sock"))
	default:
		return nil, err
	}
}

func dial(path string, uid int, peerOf func(*net.UnixConn) (sshagent.Peer, error)) (*net.UnixConn, error) {
	fi, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if err := privateInfo(fi, uid, filepath.Dir(path)); err != nil {
		return nil, err
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	p, err := peerOf(c)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if p.UID != uid {
		_ = c.Close()
		return nil, ErrPeer
	}
	return c, nil
}
