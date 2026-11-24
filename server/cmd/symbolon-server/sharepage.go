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
	"github.com/WayneNani/symbolon/server/internal/store"
)

// The recipient page of share links (spec/08 §6, §7): exactly three static files, read once at start from
// SYMBOLON_SHARE_DIR and served from memory under /share/ with the headers of SL-18. Without the setting the server
// serves no HTML and does not mount ShareLinkService. With SYMBOLON_REQUEST_LINKS=on the submitter page of request
// links (spec/18 §8) is read from the same directory and served under /request/ with the headers of RL-18.

// sharePageFiles maps the served paths to the file names of the build (share/build.sh) and their media types.
var sharePageFiles = []struct{ path, name, ctype string }{
	{"/share/", "index.html", "text/html; charset=utf-8"},
	{"/share/share.js", "share.js", "text/javascript; charset=utf-8"},
	{"/share/share.css", "share.css", "text/css; charset=utf-8"},
}

// requestPageFiles are the files of the submitter page of request links (share/build.sh builds both pages).
var requestPageFiles = []struct{ path, name, ctype string }{
	{"/request/", "request.html", "text/html; charset=utf-8"},
	{"/request/request.js", "request.js", "text/javascript; charset=utf-8"},
	{"/request/request.css", "request.css", "text/css; charset=utf-8"},
}

// maxPageFile bounds each file of the page (the build is a few KiB).
const maxPageFile = 1 << 20

type pageFile struct {
	body  []byte
	ctype string
}

// sharePage is the loaded recipient page and, with request links, the submitter page.
type sharePage struct {
	files map[string]pageFile
	// sums lists "<sha256>  <name>" per file, as share/SHA256SUMS does.
	sums []string
	// request is set when the submitter page is loaded (request links on).
	request bool
	// mail is set when email confirmation is on (spec/18 MC-16): the CSPs then list the code procedures.
	mail bool
}

var errPageFile = errors.New("share page: file too large")

// loadSharePage reads the three files of the page from dir.
func loadSharePage(dir string) (*sharePage, error) {
	p := &sharePage{files: map[string]pageFile{}}
	if err := p.load(dir, sharePageFiles); err != nil {
		return nil, err
	}
	return p, nil
}

// loadRequest adds the three files of the submitter page from dir (request links on).
func (p *sharePage) loadRequest(dir string) error {
	if err := p.load(dir, requestPageFiles); err != nil {
		return err
	}
	p.request = true
	return nil
}

func (p *sharePage) load(dir string, files []struct{ path, name, ctype string }) error {
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(dir, f.name)) //nolint:gosec // G304: the operator's configured directory
		if err != nil {
			return fmt.Errorf("share page: %w", err)
		}
		if len(b) > maxPageFile {
			return fmt.Errorf("%w: %s", errPageFile, f.name)
		}
		p.files[f.path] = pageFile{body: b, ctype: f.ctype}
		sum := crypto.Hash(b)
		p.sums = append(p.sums, hex.EncodeToString(sum[:])+"  "+f.name)
	}
	return nil
}

// requests reports whether request links are on; a nil page (no page at all) means off.
func (p *sharePage) requests() bool {
	if p == nil {
		return false
	}
	return p.request
}

// mailConfirm reports whether email confirmation is on; a nil page means off.
func (p *sharePage) mailConfirm() bool {
	if p == nil {
		return false
	}
	return p.mail
}

// paths returns the served paths: the share page's and, with request links, the submitter page's.
func (p *sharePage) paths() []string {
	var out []string
	for _, f := range sharePageFiles {
		out = append(out, f.path)
	}
	if p.request {
		for _, f := range requestPageFiles {
			out = append(out, f.path)
		}
	}
	return out
}

// purger returns the periodic purge: share links and, with request links, request links (SL-13, RL-13), and with
// email confirmation the mail queue (MC-9).
func (p *sharePage) purger(st *store.Store) func(context.Context) (int, error) {
	purges := []func(context.Context) (int, error){st.PurgeShareLinks}
	if p.request {
		purges = append(purges, st.PurgeRequestLinks)
	}
	if p.mail {
		purges = append(purges, st.PurgeMailJobs)
	}
	return func(ctx context.Context) (int, error) {
		total := 0
		for _, purge := range purges {
			n, err := purge(ctx)
			total += n
			if err != nil {
				return total, err
			}
		}
		return total, nil
	}
}

// pageCSP is the Content-Security-Policy of the page (SL-18): its own script and stylesheet, one fetch endpoint
// (two with email confirmation, MC-16), nothing else, Trusted Types without a policy.
func pageCSP(origin string, mail bool) string {
	connect := origin + api.OpenShareLinkProcedure
	if mail {
		connect += " " + origin + api.SendShareLinkCodeProcedure
	}
	return strings.Join([]string{
		"default-src 'none'",
		"script-src " + origin + "/share/share.js",
		"style-src " + origin + "/share/share.css",
		"connect-src " + connect,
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

// requestCSP is the Content-Security-Policy of the submitter page (RL-18): as pageCSP with its own script,
// stylesheet and exactly the two request-link procedures (three with email confirmation, MC-16).
func requestCSP(origin string, mail bool) string {
	connect := origin + api.OpenRequestLinkProcedure + " " + origin + api.SubmitRequestLinkProcedure
	if mail {
		connect += " " + origin + api.SendRequestLinkCodeProcedure
	}
	return strings.Join([]string{
		"default-src 'none'",
		"script-src " + origin + "/request/request.js",
		"style-src " + origin + "/request/request.css",
		"connect-src " + connect,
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

// Permissions-Policy of the pages: the share page may write to the clipboard (copy buttons), the submitter page
// may not (SL-18, RL-18).
const (
	sharePermissions = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), " +
		"clipboard-write=(self)"
	requestPermissions = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), " +
		"clipboard-write=()"
)

// handler serves one file of a page with the security headers of SL-18 (share page) or RL-18 (submitter page).
func (p *sharePage) handler(path, origin string) http.Handler {
	f := p.files[path]
	csp, perms := pageCSP(origin, p.mail), sharePermissions
	if strings.HasPrefix(path, "/request/") {
		csp, perms = requestCSP(origin, p.mail), requestPermissions
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Type", f.ctype)
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		h.Set("Permissions-Policy", perms)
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
