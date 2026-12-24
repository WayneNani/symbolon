package main

import "C"

import (
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/WayneNani/symbolon/desktop/internal/shell"
)

// The Go half of the webview guard, called by guard_linux.c and guard_darwin.m.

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
