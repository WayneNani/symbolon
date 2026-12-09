package main

/*
#cgo linux pkg-config: gtk+-3.0
#include <glib.h>
int symbolon_clipboard_probe(char **text, char **hint, char **primary);
*/
import "C"

import "unsafe"

// clipboardView is what another program sees on the clipboard (tests, clipboard_linux_test.go).
type clipboardView struct {
	text, hint, primary string
	hasText, hasHint    bool
}

// probeClipboard reads the clipboard back through GTK on the calling OS thread; ok is false without a display.
func probeClipboard() (v clipboardView, ok bool) {
	var text, hint, primary *C.char
	if C.symbolon_clipboard_probe(&text, &hint, &primary) == 0 {
		return v, false
	}
	take := func(p *C.char) (string, bool) {
		if p == nil {
			return "", false
		}
		defer C.g_free(C.gpointer(unsafe.Pointer(p)))
		return C.GoString(p), true
	}
	v.text, v.hasText = take(text)
	v.hint, v.hasHint = take(hint)
	v.primary, _ = take(primary)
	return v, true
}
