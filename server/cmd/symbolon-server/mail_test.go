package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// TestMailConfirmConfig: SYMBOLON_MAIL_CONFIRM is off by default, "on" needs the pages (spec/18 MC-16).
func TestMailConfirmConfig(t *testing.T) {
	base := map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org"}
	c, err := loadConfig(env(base))
	if err != nil || c.mail {
		t.Fatalf("default: %v %v", c.mail, err)
	}
	base["SYMBOLON_MAIL_CONFIRM"] = "on"
	if _, err := loadConfig(env(base)); err == nil || !strings.Contains(err.Error(), "SYMBOLON_MAIL_CONFIRM") {
		t.Fatalf("on without pages: %v", err)
	}
	base["SYMBOLON_SHARE_DIR"] = "/d"
	if c, err := loadConfig(env(base)); err != nil || !c.mail {
		t.Fatalf("on: %v %v", c.mail, err)
	}
	base["SYMBOLON_MAIL_CONFIRM"] = "yes"
	if _, err := loadConfig(env(base)); err == nil {
		t.Fatal("yes accepted")
	}
	var nilPage *sharePage
	if nilPage.mailConfirm() {
		t.Fatal("a nil page has email confirmation")
	}
}

// TestMailConfirmCSP: with email confirmation the pages may also call their code procedure, and only then.
func TestMailConfirmCSP(t *testing.T) {
	const origin = "https://vault.example.org"
	for _, mail := range []bool{false, true} {
		share, request := pageCSP(origin, mail), requestCSP(origin, mail)
		if strings.Contains(share, "SendShareLinkCode") != mail || strings.Contains(request, "SendRequestLinkCode") != mail {
			t.Fatalf("mail %v: %s / %s", mail, share, request)
		}
		if strings.Contains(share, "RequestLinkService") || strings.Contains(request, "ShareLinkService") {
			t.Fatal("a page may call the other service")
		}
	}
	if !strings.Contains(pageCSP(origin, true), "connect-src "+origin+"/symbolon.v1.ShareLinkService/OpenShareLink "+
		origin+"/symbolon.v1.ShareLinkService/SendShareLinkCode;") {
		t.Fatal(pageCSP(origin, true))
	}
}

// TestRunWithMailConfirm: the routes serve the pages with the extended CSP and the code procedures; the purge
// includes the mail queue.
func TestRunWithMailConfirm(t *testing.T) {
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
	if err := p.loadRequest(dir); err != nil {
		t.Fatal(err)
	}
	p.mail = true
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := routes(st, nil, "https://vault.example.org", nil, p, store.Quota{}, store.Quota{}, nil, nil, nil, log)
	for path, want := range map[string]string{"/share/": "SendShareLinkCode", "/request/": "SendRequestLinkCode"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), want) {
			t.Errorf("%s: %s", path, w.Header().Get("Content-Security-Policy"))
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/symbolon.v1.ShareLinkService/SendShareLinkCode", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest { // mounted and validated
		t.Errorf("SendShareLinkCode: %d", w.Code)
	}
	if n, err := p.purger(st)(context.Background()); err != nil || n != 0 {
		t.Fatalf("purges: %d %v", n, err)
	}
	// the share-link purge succeeds, the mail purge fails
	if _, err := db.Admin.Exec(context.Background(), "revoke execute on function app.purge_mail_jobs() from app_rw"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.purger(st)(context.Background()); err == nil {
		t.Fatal("failing mail purge")
	}
}
