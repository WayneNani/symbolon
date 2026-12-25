package main

/*
#cgo CFLAGS: -fobjc-arc
#cgo LDFLAGS: -framework Cocoa -framework WebKit -framework UniformTypeIdentifiers
#include <stdlib.h>
void symbolon_install_guard(void);
int symbolon_probe_guard(int with_wails);
int symbolon_probe_load(const char *url);
char *symbolon_probe_run(const char *js, int wait_ms);
void symbolon_main_loop(void);
*/
import "C"

import "unsafe"

// installGuard installs the navigation guard and the IPC filter on the webview, on the main thread
// (guard_darwin.m). Idempotent.
func installGuard() { C.symbolon_install_guard() }

// probeGuard, probeLoad, probeRun and mainLoop drive the guard in the tests (guard_darwin_test.go).
func probeGuard(withWails bool) bool {
	var with C.int
	if withWails {
		with = 1
	}
	return C.symbolon_probe_guard(with) != 0
}

func probeLoad(url string) bool {
	u := C.CString(url)
	defer C.free(unsafe.Pointer(u))
	return C.symbolon_probe_load(u) != 0
}

func probeRun(js string, waitMS int) string {
	j := C.CString(js)
	defer C.free(unsafe.Pointer(j))
	out := C.symbolon_probe_run(j, C.int(waitMS))
	defer C.free(unsafe.Pointer(out))
	return C.GoString(out)
}

func mainLoop() { C.symbolon_main_loop() }
