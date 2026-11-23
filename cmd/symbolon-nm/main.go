// Command symbolon-nm is the native-messaging host of the Symbolon browser extension (spec/14 §2): the browser
// starts it for the extension and it relays between the extension (stdin, stdout) and the running desktop app
// (its socket in $XDG_RUNTIME_DIR/symbolon/browser.sock). It holds no key; the messages are encrypted end to end
// between extension and app. Installed by scripts/install-native-host.sh (docs/extension.md).
package main

import (
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"strconv"

	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/nmhost"
	"github.com/WayneNani/symbolon/internal/version"
)

func main() {
	// The self-test of the updater (spec/16 UP-13); a browser never starts the host with this single argument.
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		os.Stdout.WriteString("symbolon-nm " + version.Version + "\n") //nolint:errcheck // nothing to do on failure
		return
	}
	_ = agentsock.Harden() // not dumpable (09 SA-21): the host relays ciphertext only, but costs nothing
	path, err := agentsock.BrowserPath(os.Getenv, runtime.GOOS)
	h := nmhost.Host{Args: os.Args[1:], Browser: browserProgram(), In: os.Stdin, Out: os.Stdout,
		Order: binary.NativeEndian,
		Dial: func() (io.ReadWriteCloser, error) {
			if err != nil {
				return nil, err
			}
			return agentsock.Dial(path)
		}}
	os.Exit(h.Run())
}

// browserProgram is the executable of the parent process (the browser), for display in the app's pairing dialog
// only; "" where it cannot be read.
func browserProgram() string {
	exe, _ := os.Readlink("/proc/" + strconv.Itoa(os.Getppid()) + "/exe")
	return exe
}
