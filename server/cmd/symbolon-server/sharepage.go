package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/api"
)

// The recipient page of share links (spec/08 §6, §7): exactly three static files, read once at start from
// SYMBOLON_SHARE_DIR and served from memory under /share/ with the headers of SL-18. Without the setting the server
// serves no HTML and does not mount ShareLinkService.

// sharePageFiles maps the served paths to the file names of the build (share/build.sh) and their media types.
var sharePageFiles = []struct{ path, name, ctype string }{
	{"/share/", "index.html", "text/html; charset=utf-8"},
	{"/share/share.js", "share.js", "text/javascript; charset=utf-8"},
	{"/share/share.css", "share.css", "text/css; charset=utf-8"},
}

// maxPageFile bounds each file of the page (the build is a few KiB).
const maxPageFile = 1 << 20

type pageFile struct {
	body  []byte
	ctype string
}

// sharePage is the loaded recipient page.
type sharePage struct {
	files map[string]pageFile
	// sums lists "<sha256>  <name>" per file, as share/SHA256SUMS does.
	sums []string
}

var errPageFile = errors.New("share page: file too large")

// loadSharePage reads the three files of the page from dir.
func loadSharePage(dir string) (*sharePage, error) {
	p := &sharePage{files: map[string]pageFile{}}
	for _, f := range sharePageFiles {
		b, err := os.ReadFile(filepath.Join(dir, f.name)) //nolint:gosec // G304: the operator's configured directory
		if err != nil {
			return nil, fmt.Errorf("share page: %w", err)
		}
		if len(b) > maxPageFile {
			return nil, fmt.Errorf("%w: %s", errPageFile, f.name)
		}
		p.files[f.path] = pageFile{body: b, ctype: f.ctype}
		sum := crypto.Hash(b)
		p.sums = append(p.sums, hex.EncodeToString(sum[:])+"  "+f.name)
	}
	return p, nil
}

// pageCSP is the Content-Security-Policy of the page (SL-18): its own script and stylesheet, one fetch endpoint,
// nothing else, Trusted Types without a policy.
func pageCSP(origin string) string {
	return strings.Join([]string{
		"default-src 'none'",
		"script-src " + origin + "/share/share.js",
		"style-src " + origin + "/share/share.css",
		"connect-src " + origin + api.OpenShareLinkProcedure,
		"img-src 'none'",
		"font-src 'none'",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'none'",
		"frame-ancestors 'none'",
		"require-trusted-types-for 'script'",
		"trusted-types 'none'",
	}, "; ")
}

// handler serves one file of the page with the security headers of SL-18.
func (p *sharePage) handler(path, origin string) http.Handler {
	f := p.files[path]
	csp := pageCSP(origin)
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Type", f.ctype)
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), "+
			"clipboard-write=(self)")
		_, _ = w.Write(f.body)
	})
}

// purgeShareLinks runs purge on every tick until ctx ends (SL-13). Failures are logged without details of shares.
func purgeShareLinks(ctx context.Context, purge func(context.Context) (int, error), tick <-chan time.Time, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			if _, err := purge(ctx); err != nil {
				log.WarnContext(ctx, "share-link purge failed", "err", err)
			}
		}
	}
}
