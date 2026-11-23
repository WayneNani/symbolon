package main

/*
#cgo linux pkg-config: gtk+-3.0 webkit2gtk-4.1
void symbolon_install_guard(void);
*/
import "C"

import (
	"fmt"
	"os"

	"github.com/WayneNani/symbolon/desktop/internal/shell"
)

// installGuard installs the navigation guard and the IPC filter on every webview, on the GTK main thread
// (guard_linux.c). Idempotent.
func installGuard() { C.symbolon_install_guard() }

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
