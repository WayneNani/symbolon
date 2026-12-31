// Command symbolon-nm is the native-messaging host of the Symbolon browser extension (spec/14 §2): the browser
// starts it for the extension and it relays between the extension (stdin, stdout) and the running desktop app
// (its socket, agentsock.DialBrowser). It holds no key; the messages are encrypted end to end between extension and
// app. "symbolon-nm install" connects the browsers of the user, "uninstall" disconnects them (docs/extension.md).
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/agentsock/sysdep"
	"github.com/WayneNani/symbolon/internal/nmhost"
	"github.com/WayneNani/symbolon/internal/nminstall"
	"github.com/WayneNani/symbolon/internal/version"
)

func main() {
	// The self-test of the updater (spec/16 UP-13); a browser never starts the host with this single argument.
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		_, _ = os.Stdout.WriteString("symbolon-nm " + version.Version + "\n") // nothing to do on failure
		return
	}
	// A browser passes the caller (BX-3), never one of these words.
	if len(os.Args) == 2 && (os.Args[1] == "install" || os.Args[1] == "uninstall") {
		if err := setUp(os.Args[1] == "install"); err != nil {
			fmt.Fprintln(os.Stderr, "symbolon-nm:", err)
			os.Exit(1)
		}
		return
	}
	_ = agentsock.Harden() // not dumpable (09 SA-21): the host relays ciphertext only, but costs nothing
	// The parent process is the browser; the app's pairing dialog shows its program.
	h := nmhost.Host{Args: os.Args[1:], Browser: sysdep.Executable(os.Getppid()), In: os.Stdin, Out: os.Stdout,
		Order: binary.NativeEndian,
		Dial: func() (io.ReadWriteCloser, error) {
			return agentsock.DialBrowser(os.Getenv, runtime.GOOS)
		}}
	os.Exit(h.Run())
}

// setUp connects or disconnects the browsers. The manifests name this program by the path it was started with: that of a
// Flatpak goes through the link to the current version.
func setUp(install bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	self, err := exec.LookPath(os.Args[0])
	if err != nil {
		return err
	}
	if self, err = filepath.Abs(self); err != nil {
		return err
	}
	i := nminstall.Installer{GOOS: runtime.GOOS, Home: home, Host: self, Out: os.Stdout, Flatpak: func(args ...string) error {
		out, err := exec.Command("flatpak", args...).CombinedOutput() //nolint:gosec,noctx // G204: fixed arguments (nminstall)
		if err != nil {
			return fmt.Errorf("flatpak %s: %w: %s", args[0], err, out)
		}
		return nil
	}}
	if install {
		return i.Install()
	}
	return i.Uninstall()
}
