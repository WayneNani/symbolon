package main

import (
	"testing"
	"time"
)

// TestLockEvents: the screen lock, sleep and a switch of the user lock the app, and a lock that hangs holds up the main
// thread for a bounded time only (07 KS-5, KS-5b).
func TestLockEvents(t *testing.T) {
	for event, name := range []string{"screen lock", "sleep", "user switch"} {
		locked := make(chan struct{}, 4)
		probeLock(func() { locked <- struct{}{} }, event)
		select {
		case <-locked:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: not locked", name)
		}
	}
	hang := make(chan struct{})
	defer close(hang)
	lockApp = func() { <-hang }
	start := time.Now()
	symbolonLock()
	if d := time.Since(start); d < lockWait || d > 2*lockWait {
		t.Fatalf("a hanging lock held the main thread for %v", d)
	}
}

// TestClipboardSecretHint: a copied value carries the hint for clipboard histories; the app reads back only its own
// value (spec/07 KS-5). It uses a clipboard of its own, not the user's.
func TestClipboardSecretHint(t *testing.T) {
	for text, want := range map[string]string{"zweiter Wert ü": "zweiter Wert ü|1|", "": "|0|",
		"a\x00b": "a\x00b|1|"} {
		if got := probeClipboard(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
