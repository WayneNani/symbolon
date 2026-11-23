package shell

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// TestCSPMatchesUI compares the header policy with the policy the UI build puts into its <meta> tag.
func TestCSPMatchesUI(t *testing.T) {
	// Relative to the package; gobco runs the test in a copy of the module, there SYMBOLON_REPO names the checkout.
	path := "../../../ui/vite.config.ts"
	if repo := os.Getenv("SYMBOLON_REPO"); repo != "" {
		path = repo + "/ui/vite.config.ts"
	}
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)export const CSP = \[(.*?)\]\.join\('; '\);`).FindSubmatch(src)
	if block == nil {
		t.Fatal("CSP constant not found in ui/vite.config.ts")
	}
	var parts []string
	for _, m := range regexp.MustCompile(`"([^"]+)"`).FindAllSubmatch(block[1], -1) {
		parts = append(parts, string(m[1]))
	}
	want := strings.Join(append(parts, "frame-ancestors 'none'"), "; ")
	if CSP != want {
		t.Fatalf("CSP differs from the UI:\n got  %s\n want %s", CSP, want)
	}
}

func TestHeaders(t *testing.T) {
	h := Headers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	for _, c := range []struct {
		method string
		code   int
	}{{http.MethodGet, 200}, {http.MethodHead, 200}, {http.MethodPost, 405}, {http.MethodPut, 405}} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, "wails://wails/index.html", nil))
		if rec.Code != c.code {
			t.Fatalf("%s: %d", c.method, rec.Code)
		}
		if rec.Header().Get("Content-Security-Policy") != CSP || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: headers %v", c.method, rec.Header())
		}
	}
}

func TestCheckBundle(t *testing.T) {
	good := `<meta http-equiv="Content-Security-Policy" content="x" />`
	for _, c := range []struct {
		fs fstest.MapFS
		ok bool
	}{
		{fstest.MapFS{"index.html": {Data: []byte(good)}}, true},
		{fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}, false},
		{fstest.MapFS{".gitkeep": {}}, false},
	} {
		if err := CheckBundle(c.fs); (err == nil) != c.ok {
			t.Fatalf("%v: %v", c.fs, err)
		}
	}
}
