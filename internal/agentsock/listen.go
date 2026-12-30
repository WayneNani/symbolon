package agentsock

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"

	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/internal/agentsock/sysdep"
)

// Listener accepts connections of the own user only, or of the users ListenShared names.
type Listener struct {
	ln   *net.UnixListener
	uids []int
	// Rejected is called for every connection of another user before it is closed (nil: ignored).
	Rejected func(sshagent.Peer)
}

// Listen creates the socket at path (SA-10) on Linux and macOS (elsewhere the peer check fails, 2.12): the directory is created with mode 0700 and must be a directory of
// this user with mode 0700 (not a symlink); an existing path is replaced only if it is a socket nobody answers;
// the socket gets mode 0600. The process umask is not changed (it is process-wide and would affect every other
// goroutine); until the chmod, the 0700 directory keeps other users out.
func Listen(path string) (*Listener, error) {
	return listen(path, os.Getuid(), nil)
}

// ListenBrowser is Listen for the socket of BrowserPath. Its directory may be there already with mode 0755: Flatpak makes it
// when a browser that may see it starts first (BX-32). A directory of this user that nobody else may write gets mode 0700.
func ListenBrowser(path string) (*Listener, error) {
	dir := filepath.Dir(path)
	if fi, err := os.Lstat(dir); err == nil && fi.IsDir() && fi.Mode().Perm()&0o022 == 0 {
		_ = os.Chmod(dir, 0o700) //nolint:gosec // G302: a directory; a failure shows in the check of Listen
	}
	return Listen(path)
}

// ListenShared creates a socket that the own user and the users uids may use (SA-27, spec/23 PX-18: the SSH agent
// of symbolon-proxy for an agent sandbox under another user). Without uids it is Listen. Otherwise the directory is
// created with mode 0711 and must be a directory of this user that neither group nor others may write (not a
// symlink); the socket gets mode 0666, and Accept closes every connection whose peer UID (SO_PEERCRED,
// getpeereid) is not the own one or one of uids.
func ListenShared(path string, uids []int) (*Listener, error) {
	return listen(path, os.Getuid(), uids)
}

func listen(path string, uid int, others []int) (*Listener, error) {
	dir, mode := privateDir, os.FileMode(0o600)
	if len(others) != 0 {
		dir, mode = sharedDir, 0o666
	}
	if err := dir(filepath.Dir(path), uid); err != nil {
		return nil, err
	}
	if err := removeStale(path); err != nil {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(path, mode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &Listener{ln: ln, uids: append([]int{uid}, others...)}, nil
}

// sharedDir creates dir (mode 0711) if needed and checks that it is a directory of uid that neither group nor others
// may write.
func sharedDir(dir string, uid int) error {
	//nolint:gosec // G301: 0711 on purpose, the listed users must traverse to the socket; nobody may list or write
	_ = os.MkdirAll(dir, 0o711) // a failure shows in the Lstat below
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafe, dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s has mode %o, writable by group or others", ErrUnsafe, dir, fi.Mode().Perm())
	}
	return ownedBy(fi, uid, dir)
}

// privateDir creates dir (mode 0700) if needed and checks that it is a directory of uid with mode 0700.
func privateDir(dir string, uid int) error {
	_ = os.MkdirAll(dir, 0o700) // a failure shows in the Lstat below
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	return privateInfo(fi, uid, dir)
}

// privateInfo checks that fi (of dir, from Lstat) is a directory of uid with mode 0700.
func privateInfo(fi fs.FileInfo, uid int, dir string) error {
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafe, dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%w: %s has mode %o, want 0700", ErrUnsafe, dir, fi.Mode().Perm())
	}
	return ownedBy(fi, uid, dir)
}

// ownedBy checks the owner of a file.
func ownedBy(fi fs.FileInfo, uid int, name string) error {
	if sysdep.Owner(fi) != uid {
		return fmt.Errorf("%w: %s belongs to another user", ErrUnsafe, name)
	}
	return nil
}

// removeStale removes a socket at path that no process answers; a live socket is ErrRunning, anything else at the
// path is ErrUnsafe.
func removeStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%w: %s exists and is not a socket", ErrUnsafe, path)
	}
	c, err := net.Dial("unix", path)
	if err == nil {
		_ = c.Close()
		return ErrRunning
	}
	return os.Remove(path)
}

// Accept returns the next connection of the own user (or of a user ListenShared names) and its peer. Connections of
// other users are closed without an answer (SO_PEERCRED, getpeereid).
func (l *Listener) Accept() (*net.UnixConn, sshagent.Peer, error) {
	for {
		c, err := l.ln.AcceptUnix()
		if err != nil {
			return nil, sshagent.Peer{}, err
		}
		p, err := peerOf(c)
		if err == nil {
			if slices.Contains(l.uids, p.UID) {
				return c, p, nil
			}
			l.reject(p)
		}
		_ = c.Close()
	}
}

func (l *Listener) reject(p sshagent.Peer) {
	if l.Rejected != nil {
		l.Rejected(p)
	}
}

// Close closes the listener and removes the socket.
func (l *Listener) Close() error { return l.ln.Close() }

// peerOf returns the credentials of the peer of a connection.
func peerOf(c *net.UnixConn) (sshagent.Peer, error) {
	raw, _ := c.SyscallConn() // fails only for a nil connection; Control reports a closed one
	var p sshagent.Peer
	var perr error
	if err := raw.Control(func(fd uintptr) {
		p.UID, p.PID, p.Program, perr = sysdep.PeerCred(int(fd))
	}); err != nil {
		return sshagent.Peer{}, err
	}
	return p, perr
}

// Harden hardens the agent process (SA-21): not dumpable and RLIMIT_CORE 0 on Linux, RLIMIT_CORE 0 on macOS.
func Harden() error { return harden() }

// harden is sysdep.Harden; the tests replace it.
var harden = sysdep.Harden

// HardenOrWarn hardens a client process first thing in main (SA-21: every client program that holds or relays
// secrets). A failure is written to w as a warning and the program goes on; on a platform without hardening
// (sysdep.ErrUnsupported) it writes nothing.
func HardenOrWarn(w io.Writer, program string) {
	err := harden()
	if err == nil {
		return
	}
	if errors.Is(err, sysdep.ErrUnsupported) {
		return
	}
	_, _ = fmt.Fprintf(w, "%s: process hardening failed (core dumps or ptrace possible): %v\n", program, err)
}
