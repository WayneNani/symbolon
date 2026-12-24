package main

import (
	"strings"
	"sync"
	"testing"
)

// TestGuardFailsClosed: without Wails's message handler the filter reports that it is not installed, and the app
// then exits with an error instead of running the webview unfiltered (OI-78); with the handler, the handler is
// blocked and the filter takes its place. The gate of the bindings opens only then (spec/26 WV-3).
func TestGuardFailsClosed(t *testing.T) {
	guardReady, readyOnce = make(chan struct{}), sync.Once{} // other tests may have opened the gate
	if installed, _ := probeFilter(false); installed {
		t.Fatal("filter reported as installed without a Wails handler")
	}
	if gateOpen() {
		t.Fatal("the bindings' gate opened without a filter")
	}
	installed, blocked := probeFilter(true)
	if !installed || !blocked {
		t.Fatalf("with a Wails handler: installed %v, blocked %v", installed, blocked)
	}
	if !gateOpen() {
		t.Fatal("the bindings' gate stayed closed after the filter was installed")
	}
	symbolonGuardReady() // a second webview: the gate stays open
	var out strings.Builder
	code := -1
	guardFailed(&out, func(c int) { code = c })
	if code != 1 || !strings.Contains(out.String(), "refusing to run") {
		t.Fatalf("exit %d, %q", code, out.String())
	}
}

// gateOpen reports whether guardReady is closed.
func gateOpen() bool {
	select {
	case <-guardReady:
		return true
	default:
		return false
	}
}
