package main

/*
#cgo linux pkg-config: gtk+-3.0 webkit2gtk-4.1
void symbolon_install_guard(void);
int symbolon_window_active(void);
int symbolon_probe_filter(int with_wails, int *blocked);
*/
import "C"

import (
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/WayneNani/symbolon/desktop/internal/shell"
)

// installGuard installs the navigation guard and the IPC filter on every webview, on the GTK main thread
// (guard_linux.c). Idempotent.
func installGuard() { C.symbolon_install_guard() }

// windowFocused reports whether a window of the app has the keyboard focus (spec/25 TY-14). Before the guard
// watched the windows it reports true, so that Auto-Type refuses rather than types into an unknown target.
func windowFocused() bool { return C.symbolon_window_active() != 0 }

//export symbolonAllowMessage
func symbolonAllowMessage(msg *C.char) C.int {
	m := C.GoString(msg)
	if shell.AllowMessage(m) {
		return 1
	}
	// Only the kind of the message: its content may carry data.
	fmt.Fprintf(os.Stderr, "symbolon-desktop: blocked an IPC message of the webview (kind %q)\n", shell.Kind(m))
	return 0
}

// guardReady is closed once the IPC filter is installed on the app's webview (spec/26 WV-3, OI-78). The bindings
// wait for it (vaultapp.Config.Ready): the page gets no answer, and so no data that could carry injected script,
// while a message could still reach the Wails runtime unfiltered.
var (
	guardReady = make(chan struct{})
	readyOnce  sync.Once
)

//export symbolonGuardReady
func symbolonGuardReady() { readyOnce.Do(func() { close(guardReady) }) }

//export symbolonGuardFailed
func symbolonGuardFailed() { guardFailed(os.Stderr, os.Exit) }

// guardFailed stops the app when the IPC filter cannot be installed on a webview (Wails's handler was not found):
// without the filter every message of the webview would reach the Wails runtime (OI-78), so the app fails closed.
func guardFailed(w io.Writer, exit func(int)) {
	fmt.Fprintln(w, "symbolon-desktop: the IPC filter of the webview could not be installed (no Wails message handler "+
		"found); refusing to run without it")
	exit(1)
}

// probeFilter runs symbolon_probe_filter (tests): whether the filter was installed and Wails's handler blocked.
func probeFilter(withWails bool) (installed, blocked bool) {
	var with, b C.int
	if withWails {
		with = 1
	}
	ok := C.symbolon_probe_filter(with, &b)
	return ok != 0, b != 0
}
