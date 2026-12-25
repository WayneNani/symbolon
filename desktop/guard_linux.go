package main

/*
#cgo linux pkg-config: gtk+-3.0 webkit2gtk-4.1
void symbolon_install_guard(void);
int symbolon_window_active(void);
int symbolon_probe_filter(int with_wails, int *blocked);
*/
import "C"

// installGuard installs the navigation guard and the IPC filter on every webview, on the GTK main thread
// (guard_linux.c). Idempotent.
func installGuard() { C.symbolon_install_guard() }

// windowFocused reports whether a window of the app has the keyboard focus (spec/25 TY-14). Before the guard
// watched the windows it reports true, so that Auto-Type refuses rather than types into an unknown target.
func windowFocused() bool { return C.symbolon_window_active() != 0 }

// probeFilter runs symbolon_probe_filter (tests): whether the filter was installed and Wails's handler blocked.
func probeFilter(withWails bool) (installed, blocked bool) {
	var with, b C.int
	if withWails {
		with = 1
	}
	ok := C.symbolon_probe_filter(with, &b)
	return ok != 0, b != 0
}
