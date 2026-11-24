// Package shell holds the parts of the desktop app's webview shell that need no GTK: the response headers of the
// asset server (CSP with frame-ancestors, konzept 9.3) and the check of the embedded UI bundle.
package shell

import (
	"errors"
	"io/fs"
	"net/http"
	"strings"
)

// CSP is the policy of ui/vite.config.ts (constant CSP, also in the <meta> tag of the bundle) plus
// frame-ancestors 'none', which a <meta> tag cannot carry. connect-src stays 'none': Wails v2 talks to Go over
// window.webkit.messageHandlers, not over fetch (docs/entscheidungen.md, AP 2.2). img-src admits blob: URLs the UI
// creates itself for website icons (spec/19 IC-12). The test compares it with the UI.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; font-src 'self'; " +
	"connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; " +
	"worker-src 'none'; manifest-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'; " +
	"frame-ancestors 'none'"

// Headers wraps the asset server: every response carries the CSP and the usual hardening headers, and only GET and
// HEAD are served (the bundle is static; nothing in the UI posts to the asset server).
func Headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", CSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=()")
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			next.ServeHTTP(w, r)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// ErrNoUI: the binary was built without the UI bundle (desktop/frontend/dist holds only the placeholder).
var ErrNoUI = errors.New("shell: the binary contains no UI bundle (build it with make desktop)")

// CheckBundle checks that the embedded bundle has an index.html that carries the CSP <meta> tag of the UI build.
func CheckBundle(dist fs.FS) error {
	b, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		return ErrNoUI
	}
	if !strings.Contains(string(b), `http-equiv="Content-Security-Policy"`) {
		return ErrNoUI
	}
	return nil
}
