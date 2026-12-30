// Package agentsock is the operating-system side of the SSH agent (spec/09 SA-10, SA-21): the socket path, the
// socket directory and file with their permissions, the replacement of stale sockets, the peer check of every
// connection and the hardening of the agent process. The protocol is in core/sshagent.
package agentsock

import (
	"errors"
	"path/filepath"
)

// Errors of this package.
var (
	// ErrNoRuntimeDir reports a Linux session without XDG_RUNTIME_DIR (no fallback to /tmp) or a macOS one without HOME.
	ErrNoRuntimeDir = errors.New("agentsock: XDG_RUNTIME_DIR (on macOS HOME) is not set; start the agent in a user session or pass --socket")
	// ErrPathTooLong reports a socket path above the limit of the platform.
	ErrPathTooLong = errors.New("agentsock: socket path too long")
	// ErrUnsupported reports a platform without an agent transport (Windows: named pipe in 2.12).
	ErrUnsupported = errors.New("agentsock: not supported on this platform")
	// ErrRunning reports a live agent at the socket path.
	ErrRunning = errors.New("agentsock: an agent is already listening on this socket")
	// ErrUnsafe reports a socket directory or path that is not a private directory or socket of this user.
	ErrUnsafe = errors.New("agentsock: unsafe socket path")
)

// Path limits of sockaddr_un.sun_path (with the terminating zero byte).
const (
	maxPathLinux  = 107
	maxPathDarwin = 103
)

// Path returns the default socket path (SA-10): Linux $XDG_RUNTIME_DIR/symbolon/ssh-agent.sock (inside Flatpak
// $XDG_RUNTIME_DIR/app/$FLATPAK_ID/symbolon/ssh-agent.sock), macOS ~/.symbolon/s/agent.sock.
func Path(getenv func(string) string, goos string) (string, error) {
	return socketPath(getenv, goos, "symbolon", "ssh-agent.sock", "agent.sock")
}

// BrowserDir is the directory of the browser extension's socket on Linux, FlatpakApp the application id of the desktop app's
// Flatpak (packaging/flatpak).
const (
	BrowserDir = "symbolon-browser"
	FlatpakApp = "space.symbolon.Desktop"
)

// BrowserPath returns the socket path of the browser extension's channel (spec/14 BX-4): Linux
// $XDG_RUNTIME_DIR/symbolon-browser/browser.sock (inside Flatpak $XDG_RUNTIME_DIR/app/$FLATPAK_ID/symbolon-browser/
// browser.sock), macOS ~/.symbolon/s/browser.sock. On Linux the directory is not that of the agent's socket: a browser from
// Flatpak gets access to the whole directory (BX-32).
func BrowserPath(getenv func(string) string, goos string) (string, error) {
	return socketPath(getenv, goos, BrowserDir, "browser.sock", "browser.sock")
}

func socketPath(getenv func(string) string, goos, linuxDir, linuxName, darwinName string) (string, error) {
	switch goos {
	case "linux":
		return linuxPath(getenv, linuxDir, linuxName)
	case "darwin":
		home := getenv("HOME")
		if home == "" {
			return "", ErrNoRuntimeDir
		}
		return checkLength(filepath.Join(home, ".symbolon", "s", darwinName), maxPathDarwin)
	}
	return "", ErrUnsupported
}

func linuxPath(getenv func(string) string, dir, name string) (string, error) {
	run := getenv("XDG_RUNTIME_DIR")
	if run == "" {
		return "", ErrNoRuntimeDir
	}
	if id := getenv("FLATPAK_ID"); id != "" {
		run = filepath.Join(run, "app", id)
	}
	return checkLength(filepath.Join(run, dir, name), maxPathLinux)
}

// checkLength refuses a path above max bytes.
func checkLength(p string, max int) (string, error) {
	if len(p) > max {
		return "", ErrPathTooLong
	}
	return p, nil
}
