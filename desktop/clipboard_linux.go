package main

/*
#cgo linux pkg-config: gtk+-3.0
#include <stdlib.h>
#include <string.h>
void symbolon_clipboard_set(const char *text, size_t len);
*/
import "C"

import (
	"context"
	"unsafe"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// setSecretText puts text on the clipboard with the password-manager hint, on the GTK main thread
// (clipboard_linux.c). The C copy of the value is wiped and freed here; GTK owns its own copy until the clipboard
// changes hands.
func setSecretText(text string) {
	b := []byte(text)
	n := len(b)
	p := C.malloc(C.size_t(n + 1))
	if n > 0 {
		C.memcpy(p, unsafe.Pointer(&b[0]), C.size_t(n))
	}
	C.symbolon_clipboard_set((*C.char)(p), C.size_t(n))
	C.memset(p, 0, C.size_t(n+1))
	C.free(p)
	clear(b)
}

// clipboardText reads the clipboard.
func clipboardText(ctx context.Context) (string, error) { return runtime.ClipboardGetText(ctx) }
