package main

import (
	"os"
	"runtime"
	"testing"
)

// TestClipboardSecretHint: a copied value reaches the clipboard as text together with the password-manager hint
// x-kde-passwordManagerHint = "secret", and not the PRIMARY selection (spec/07 KS-5); a later copy replaces it.
// Needs a display (Xvfb in CI: SYMBOLON_REQUIRE_DISPLAY makes a missing one fail instead of skip).
func TestClipboardSecretHint(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, ok := probeClipboard(); !ok {
		if os.Getenv("SYMBOLON_REQUIRE_DISPLAY") != "" {
			t.Fatal("no display (SYMBOLON_REQUIRE_DISPLAY is set)")
		}
		t.Skip("no display")
	}
	for _, value := range []string{"korrekt Pferd Batterie Heftklammer", "zweiter Wert ü", ""} {
		setSecretText(value)
		v, _ := probeClipboard()
		if !v.hasText || v.text != value {
			t.Fatalf("clipboard text %q (present %v), want %q", v.text, v.hasText, value)
		}
		if !v.hasHint || v.hint != "secret" {
			t.Fatalf("hint %q (present %v), want \"secret\"", v.hint, v.hasHint)
		}
		if value != "" && v.primary == value {
			t.Fatal("the value reached the PRIMARY selection")
		}
	}
}
