package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// pageDir writes a fake build of the recipient page.
func pageDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"index.html": "<!doctype html><title>x</title>", "share.js": "void 0;",
		"share.css": "body{}"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadSharePage(t *testing.T) {
	dir := pageDir(t)
	p, err := loadSharePage(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.sums) != 3 || !strings.HasSuffix(p.sums[0], "  index.html") || len(strings.Fields(p.sums[1])[0]) != 64 {
		t.Fatalf("sums: %q", p.sums)
	}
	if _, err := loadSharePage(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing directory accepted")
	}
	if err := os.Remove(filepath.Join(dir, "share.css")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSharePage(dir); err == nil {
		t.Error("missing file accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "share.css"), make([]byte, maxPageFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSharePage(dir); !errors.Is(err, errPageFile) {
		t.Errorf("oversized file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "share.css"), make([]byte, maxPageFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSharePage(dir); err != nil {
		t.Errorf("file of exactly the limit: %v", err)
	}
}

// TestSharePageRoutes: with a page, /share/ and its two assets are served with the headers of spec/08 SL-18 and
// ShareLinkService is mounted; nothing else under /share/ exists, and without a page nothing at all.
func TestSharePageRoutes(t *testing.T) {
	db := testdb.New(t)
	st, err := store.Open(context.Background(), db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p, err := loadSharePage(pageDir(t))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	const origin = "https://vault.example.org"
	h := routes(st, nil, origin, nil, p, store.Quota{}, store.Quota{}, nil, nil, nil, log)
	do := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(w, r)
		return w
	}
	for path, want := range map[string]string{"/share/": "text/html", "/share/share.js": "text/javascript",
		"/share/share.css": "text/css"} {
		w := do(http.MethodGet, path)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), want) {
			t.Fatalf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
		csp := w.Header().Get("Content-Security-Policy")
		for _, part := range []string{"default-src 'none'", "script-src " + origin + "/share/share.js",
			"connect-src " + origin + "/symbolon.v1.ShareLinkService/OpenShareLink", "require-trusted-types-for 'script'",
			"trusted-types 'none'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, part) {
				t.Errorf("%s: CSP lacks %q: %s", path, part, csp)
			}
		}
		for k, v := range map[string]string{"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
			"Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin"} {
			if w.Header().Get(k) != v {
				t.Errorf("%s: %s = %q", path, k, w.Header().Get(k))
			}
		}
	}
	if w := do(http.MethodGet, "/share/"); !bytes.Equal(w.Body.Bytes(), []byte("<!doctype html><title>x</title>")) {
		t.Error("page body")
	}
	for _, path := range []string{"/share/index.html", "/share/other.js", "/share", "/"} {
		if w := do(http.MethodGet, path); w.Code == http.StatusOK {
			t.Errorf("%s is served", path)
		}
	}
	if w := do(http.MethodPost, "/symbolon.v1.ShareLinkService/OpenShareLink"); w.Code != http.StatusBadRequest {
		t.Errorf("OpenShareLink with a page: %d", w.Code)
	}
	off := routes(st, nil, origin, nil, nil, store.Quota{}, store.Quota{}, nil, nil, nil, log)
	for _, path := range []string{"/share/", "/symbolon.v1.ShareLinkService/OpenShareLink"} {
		w := httptest.NewRecorder()
		off.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}")))
		if w.Code == http.StatusOK || w.Code == http.StatusBadRequest {
			t.Errorf("without a page %s answers %d", path, w.Code)
		}
	}
}

func TestPurgeShareLinksLoop(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	tick := make(chan time.Time)
	calls := make(chan struct{})
	fail := errors.New("database down")
	n := 0
	purge := func(context.Context) (int, error) {
		n++
		defer func() { calls <- struct{}{} }()
		if n == 2 {
			return 0, fail
		}
		return 1, nil
	}
	done := make(chan struct{})
	go func() { purgeShareLinks(ctx, purge, tick, log); close(done) }()
	for range 2 {
		tick <- time.Now()
		<-calls
	}
	cancel()
	<-done
	if n != 2 || !strings.Contains(logs.String(), "share-link purge failed") || strings.Count(logs.String(), "purge failed") != 1 {
		t.Fatalf("calls %d, log %q", n, logs.String())
	}
}

func TestRunWithSharePage(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	base := map[string]string{"SYMBOLON_DATABASE_URL": "postgres://u@127.0.0.1:1/x?sslmode=disable",
		"SYMBOLON_ORIGIN": "https://vault.example.org", "SYMBOLON_SHARE_DIR": filepath.Join(t.TempDir(), "missing")}
	if err := run(context.Background(), env(base), log, func(string) {}); err == nil || !strings.Contains(err.Error(), "share page") {
		t.Errorf("missing page directory: %v", err)
	}
	db := testdb.New(t)
	ctx, cancel := context.WithCancel(context.Background())
	e := env(map[string]string{"SYMBOLON_DATABASE_URL": db.AppURL, "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_INSECURE_DB": "true", "SYMBOLON_LISTEN_ADDR": "127.0.0.1:0", "SYMBOLON_SHARE_DIR": pageDir(t)})
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, e, log, func(a string) { addr <- a }) }()
	var base2 string
	select {
	case a := <-addr:
		base2 = "http://" + a
	case err := <-done:
		t.Fatal(err)
	}
	res, err := http.Get(base2 + "/share/")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("page: %d", res.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// requestPageDir writes a fake build of both pages.
func requestPageDir(t *testing.T) string {
	t.Helper()
	dir := pageDir(t)
	for name, body := range map[string]string{"request.html": "<!doctype html><title>r</title>", "request.js": "void 1;",
		"request.css": "main{}"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadRequestPage(t *testing.T) {
	dir := requestPageDir(t)
	p, err := loadSharePage(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.requests() || len(p.paths()) != 3 {
		t.Fatal("request page without loadRequest")
	}
	if err := p.loadRequest(dir); err != nil {
		t.Fatal(err)
	}
	if !p.requests() || len(p.sums) != 6 || !strings.HasSuffix(p.sums[3], "  request.html") || len(p.paths()) != 6 {
		t.Fatalf("request page: %q %q", p.sums, p.paths())
	}
	var none *sharePage
	if none.requests() {
		t.Fatal("no page reports request links")
	}
	q, _ := loadSharePage(pageDir(t))
	if err := q.loadRequest(pageDir(t)); err == nil || q.requests() {
		t.Fatalf("missing request files: %v", err)
	}
}

// TestRequestPageRoutes: with request links, /request/ and its two assets are served with the headers of spec/18
// RL-18 (own script, style and the two procedures; no clipboard) and RequestLinkService is mounted; without, neither.
func TestRequestPageRoutes(t *testing.T) {
	db := testdb.New(t)
	st, err := store.Open(context.Background(), db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dir := requestPageDir(t)
	p, err := loadSharePage(dir)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	const origin = "https://vault.example.org"
	shareOnly := routes(st, nil, origin, nil, p, store.Quota{}, store.Quota{}, nil, nil, nil, log)
	for _, path := range []string{"/request/", "/request/request.js"} {
		w := httptest.NewRecorder()
		shareOnly.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code == http.StatusOK {
			t.Errorf("without request links %s is served", path)
		}
	}
	w := httptest.NewRecorder()
	shareOnly.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/symbolon.v1.RequestLinkService/OpenRequestLink", strings.NewReader("{}")))
	if w.Code != http.StatusNotFound {
		t.Errorf("RequestLinkService without request links: %d", w.Code)
	}
	if err := p.loadRequest(dir); err != nil {
		t.Fatal(err)
	}
	h := routes(st, nil, origin, nil, p, store.Quota{}, store.Quota{}, nil, nil, nil, log)
	for path, want := range map[string]string{"/request/": "text/html", "/request/request.js": "text/javascript",
		"/request/request.css": "text/css"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), want) {
			t.Fatalf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
		csp := w.Header().Get("Content-Security-Policy")
		for _, part := range []string{"default-src 'none'", "script-src " + origin + "/request/request.js",
			"style-src " + origin + "/request/request.css",
			"connect-src " + origin + "/symbolon.v1.RequestLinkService/OpenRequestLink " + origin +
				"/symbolon.v1.RequestLinkService/SubmitRequestLink", "trusted-types 'none'"} {
			if !strings.Contains(csp, part) {
				t.Errorf("%s: CSP lacks %q: %s", path, part, csp)
			}
		}
		if strings.Contains(csp, "ShareLinkService") || w.Header().Get("Referrer-Policy") != "no-referrer" ||
			!strings.Contains(w.Header().Get("Permissions-Policy"), "clipboard-write=()") {
			t.Errorf("%s: headers %v", path, w.Header())
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/share/", nil))
	if !strings.Contains(w.Header().Get("Permissions-Policy"), "clipboard-write=(self)") {
		t.Error("share page lost its clipboard permission")
	}
	for _, path := range []string{"/request/request.html", "/request", "/request/x"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code == http.StatusOK {
			t.Errorf("%s is served", path)
		}
	}
	w = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/symbolon.v1.RequestLinkService/OpenRequestLink", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Errorf("OpenRequestLink with request links: %d", w.Code)
	}
}

func TestPurger(t *testing.T) {
	db := testdb.New(t)
	st, err := store.Open(context.Background(), db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := &sharePage{}
	if n, err := p.purger(st)(context.Background()); err != nil || n != 0 {
		t.Fatalf("share purge: %d %v", n, err)
	}
	p.request = true
	if n, err := p.purger(st)(context.Background()); err != nil || n != 0 {
		t.Fatalf("both purges: %d %v", n, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.purger(st)(ctx); err == nil {
		t.Fatal("purge with a cancelled context")
	}
	// The share-link purge succeeds, the request-link purge fails.
	if _, err := db.Admin.Exec(context.Background(), "revoke execute on function app.purge_request_links() from app_rw"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.purger(st)(context.Background()); err == nil {
		t.Fatal("failing request-link purge")
	}
}

func TestRequestLinksConfig(t *testing.T) {
	for _, tc := range []struct {
		v, dir string
		on, ok bool
	}{
		{"", "", false, true}, {"off", "/d", false, true}, {"on", "/d", true, true}, {"on", "", false, false},
		{"yes", "/d", false, false},
	} {
		on, err := requestLinks(tc.v, tc.dir)
		if on != tc.on || (err == nil) != tc.ok {
			t.Errorf("%q %q: %v %v", tc.v, tc.dir, on, err)
		}
	}
	_, err := loadConfig(env(map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_REQUEST_LINKS": "on"}))
	if err == nil {
		t.Fatal("request links without a page directory")
	}
}

func TestRunWithRequestPage(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db := testdb.New(t)
	base := map[string]string{"SYMBOLON_DATABASE_URL": db.AppURL, "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_INSECURE_DB": "true", "SYMBOLON_LISTEN_ADDR": "127.0.0.1:0", "SYMBOLON_SHARE_DIR": pageDir(t),
		"SYMBOLON_REQUEST_LINKS": "on"}
	if err := run(context.Background(), env(base), log, func(string) {}); err == nil || !strings.Contains(err.Error(), "share page") {
		t.Errorf("missing request files: %v", err)
	}
	base["SYMBOLON_SHARE_DIR"] = requestPageDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, env(base), log, func(a string) { addr <- a }) }()
	var url string
	select {
	case a := <-addr:
		url = "http://" + a
	case err := <-done:
		t.Fatal(err)
	}
	res, err := http.Get(url + "/request/")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("request page: %d", res.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
