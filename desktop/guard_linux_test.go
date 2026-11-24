package main

import (
	"strings"
	"testing"
)

// TestGuardFailsClosed: without Wails's message handler the filter reports that it is not installed, and the app
// then exits with an error instead of running the webview unfiltered (OI-78); with the handler, the handler is
// blocked and the filter takes its place.
func TestGuardFailsClosed(t *testing.T) {
	if installed, _ := probeFilter(false); installed {
		t.Fatal("filter reported as installed without a Wails handler")
	}
	installed, blocked := probeFilter(true)
	if !installed || !blocked {
		t.Fatalf("with a Wails handler: installed %v, blocked %v", installed, blocked)
	}
	var out strings.Builder
	code := -1
	guardFailed(&out, func(c int) { code = c })
	if code != 1 || !strings.Contains(out.String(), "refusing to run") {
		t.Fatalf("exit %d, %q", code, out.String())
	}
}
