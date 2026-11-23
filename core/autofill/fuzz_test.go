package autofill

import (
	"strings"
	"testing"
)

// FuzzMatch feeds untrusted targets (reported by other apps and browsers) and item URLs (written by any writer of
// a vault). Neither may panic; a valid web target always matches its own origin and never an app URL, and an app
// target always matches its own androidapp URL and never a web URL.
func FuzzMatch(f *testing.F) {
	f.Add("https://example.org", "com.example.app", "https://example.org/login")
	f.Add("http://192.0.2.1:8080", "org.example", "androidapp://org.example/")
	f.Add("https://EXAMPLE.org.", "a", "example.org")
	f.Add("https://x:65535", "a.b.c", "https://x:443")
	f.Fuzz(func(t *testing.T, origin, app, item string) {
		if w, err := Web(origin); err == nil {
			_ = w.Matches(item)
			if !w.Matches(origin) {
				t.Fatalf("Web(%q) does not match itself", origin)
			}
			if w.Matches("androidapp://" + w.Host()) {
				t.Fatalf("Web(%q) matches an app URL", origin)
			}
		}
		if a, err := App(app); err == nil {
			_ = a.Matches(item)
			if !a.Matches("androidapp://" + app) {
				t.Fatalf("App(%q) does not match itself", app)
			}
			if a.Matches("https://" + strings.ToLower(app)) {
				t.Fatalf("App(%q) matches a web URL", app)
			}
		}
	})
}
