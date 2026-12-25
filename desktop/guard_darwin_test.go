package main

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

func init() { runtime.LockOSThread() } // TestMain gets the main thread, on which AppKit and WebKit work

func TestMain(m *testing.M) {
	go func() { os.Exit(m.Run()) }()
	mainLoop()
}

const page = "wails://wails/"

// send posts a message to the handler of the given window.
const send = `const send = (w, m) => { try { w.webkit.messageHandlers.external.postMessage(m) } catch {} };`

// probeFilter guards a webview (TestGuardFailsClosed): whether the guard was installed and Wails's object no longer gets
// a forbidden message.
func probeFilter(withWails bool) (installed, blocked bool) {
	if !probeGuard(withWails) {
		return false, false
	}
	return true, probeLoad(page) && probeRun(send+`send(window, "Q")`, 200) == page
}

// TestGuardMessages: only allowed messages of the main frame reach Wails's object (spec/26 WV-2).
func TestGuardMessages(t *testing.T) {
	if !probeGuard(true) || !probeLoad(page) {
		t.Fatal("no guarded page")
	}
	const call = `C{"name":"vaultapp.Bindings.GetAppInfo","args":[],"callbackID":"1"}`
	got := probeRun(send+`
		for (const m of ["Q", "BO:https://example.org", "drag", "wails:openInspector", "", "\ud800", 1, null, ["runtime:ready"],
			{a: "runtime:ready"}, 'C{"name":":wails:ClipboardGetText"}']) send(window, m);
		try { window.webkit.messageHandlers.renamed.postMessage("runtime:ready") } catch {}
		const f = document.createElement("iframe");
		document.documentElement.append(f);
		send(f.contentWindow, "runtime:ready");
		send(window, '`+call+`');
		send(window, "runtime:ready");`, 300)
	if want := call + "\nruntime:ready\n" + page; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestGuardNavigation: the page can leave wails://wails/ neither by script nor by the app, opens no window and loads no
// frame (WV-1).
func TestGuardNavigation(t *testing.T) {
	for name, js := range map[string]string{
		"other host":   `location.href = "wails://other/"`,
		"web":          `location.href = "https://example.invalid/"`,
		"data":         `location.href = "data:text/html,x"`,
		"blank":        `location.href = "about:blank"`,
		"prefix":       `location.href = "wails://wails.example/"`,
		"new window":   `if (window.open("wails://wails/x")) location.hash = "opened"`,
		"blank target": `const a = document.createElement("a"); a.href = "wails://wails/x"; a.target = "_blank"; a.click()`,
		"download":     `const a = document.createElement("a"); a.href = "wails://wails/x"; a.download = "x"; a.click()`,
	} {
		if !probeGuard(true) || !probeLoad(page) {
			t.Fatal("no guarded page")
		}
		if got := probeRun(js, 300); got != page {
			t.Errorf("%s: %q", name, got)
		}
	}
	got := probeRun(send+`
		const f = document.createElement("iframe");
		f.src = "wails://wails/frame";
		f.onload = () => send(window, "L" + (f.contentDocument?.title ?? "other origin"));
		document.documentElement.append(f)`, 500)
	if strings.Contains(got, "probe") || strings.Contains(got, "other origin") {
		t.Errorf("a frame loaded: %q", got)
	}
	if !probeLoad(page + "again") {
		t.Error("navigation within wails://wails/ is blocked")
	}
	if got := probeRun(`0`, 0); !strings.HasSuffix(got, page+"again") {
		t.Errorf("page is %q", got)
	}
}
