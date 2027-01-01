// Command symbolon-server serves the Symbolon Connect API. The only routes are the Connect services (internal/api),
// /healthz and, only with SYMBOLON_SHARE_DIR, the static recipient page of share links under /share/ (spec/08 §7)
// and, with SYMBOLON_REQUEST_LINKS=on as well, the submitter page of request links under /request/ (spec/18 §8);
// otherwise it serves no HTML. TLS is terminated by the reverse proxy in front of it. Every hour it deletes access
// records past their retention (spec/05 §15.3 AU-3).
//
// "symbolon-server healthcheck" asks a running server's /healthz at SYMBOLON_LISTEN_ADDR and exits 0 when it answers
// 200: the container image has no shell and no curl, so this is the container health check. "symbolon-server version"
// prints the build (version and commit, set by scripts/build-release.sh); the server also logs it at start. /healthz
// does not show it: it is reachable through the reverse proxy, and the build would tell a scanner which known flaws
// apply, which nothing else the server answers reveals.
//
// Configuration (environment):
//
//	SYMBOLON_DATABASE_URL       runtime role app_rw, sslmode=verify-full (required)
//	SYMBOLON_ORIGIN             public origin of this server, e.g. https://vault.example.org (required)
//	SYMBOLON_LISTEN_ADDR        default 127.0.0.1:8080
//	SYMBOLON_RP_ID              WebAuthn RP ID of this deployment (spec/02 §13, RI-5), default symbolon.space. A
//	                            lowercase host name with at least two labels, no scheme, port or path; the server
//	                            refuses to start otherwise. Accounts pin their RP ID; clients refuse a server
//	                            configured for another one. Use a dedicated subdomain (docs/betrieb.md)
//	SYMBOLON_WEBAUTHN_ORIGINS   web origins for the RP ID, default https://<SYMBOLON_RP_ID>
//	SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS  native-app origins (android:apk-key-hash:... of the signing certificate of the
//	                            app builds that may sign in, e.g. an own build for an own RP ID), comma separated
//	SYMBOLON_TRUSTED_PROXIES    CIDRs whose X-Forwarded-For is honoured, comma separated
//	SYMBOLON_INSECURE_DB        "true" allows a database URL without verify-full (local development only)
//	SYMBOLON_SHARE_DIR          directory with the built recipient page (index.html, share.js, share.css); enables
//	                            share links (ShareLinkService, /share/). Unset: share links are off
//	SYMBOLON_REQUEST_LINKS      "on" enables request links (RequestLinkService, /request/ from request.html,
//	                            request.js, request.css in SYMBOLON_SHARE_DIR, spec/18 §7); default off
//	SYMBOLON_MAIL_CONFIRM       "on" accepts links with email confirmation and serves the code requests (spec/18
//	                            §10, MC-16); needs SYMBOLON_SHARE_DIR. The server sends no mail: the separate
//	                            symbolon-mailer reads the queue. Default off
//	SYMBOLON_ATTACHMENT_VAULT_QUOTA    attachment bytes per vault (spec/04 AT-8), default 2 GiB
//	SYMBOLON_ATTACHMENT_ACCOUNT_QUOTA  attachment bytes per uploading account, default 8 GiB
//	SYMBOLON_ITEM_VAULT_QUOTA          bytes of item revisions per vault (spec/04 IQ-1), default 1 GiB
//	SYMBOLON_ITEM_ACCOUNT_QUOTA        bytes of item revisions per writing account, default 4 GiB
//	SYMBOLON_PUSH_ORIGINS       push origins (https://host[:port], comma separated) that device subscriptions may use
//	                            (spec/17 NT-19); enables the notifier. It and the pushes to witnesses (below) are the
//	                            only outbound traffic of the server. Unset: no notifications
//	SYMBOLON_PUSH_ALLOW_PRIVATE "true" lets the notifier reach private addresses (a push server in the LAN, NT-17)
//	SYMBOLON_PUSH_CA            PEM file with the CA certificates the notifier trusts instead of the system roots (a
//	                            push server behind an internal CA, NT-21); only for the push client; needs
//	                            SYMBOLON_PUSH_ORIGINS. Unset: the system roots of the image
//	SYMBOLON_TLOG_SEED_FILE     file with the 32-byte seed of the transparency log's key (spec/20 LK-1). With it the
//	                            server signs checkpoints for witnesses; its log shows the verifier key at start. Unset:
//	                            it signs nothing, and clients compare the unsigned tree as before
//	SYMBOLON_TLOG_LOCK_DIR      writable directory of the consistency lock (LK-3a), on a volume that no backup sets
//	                            back; required with SYMBOLON_TLOG_SEED_FILE
//	SYMBOLON_TLOG_GENERATION    generation of the tree (CP-1), default 1. A higher one, with a new seed, after a restore
//	                            from an older backup (docs/betrieb.md)
//	SYMBOLON_TLOG_PUSH_INTERVAL least time between two checkpoints sent to one witness (WP-1), default and least 15m
//	SYMBOLON_WITNESSES          co-signers whose co-signatures the server keeps and relays (TL-14), comma separated, at
//	                            most 8: "<verifier key> [<verifier key>] [https://<push URL>]". The server sends its
//	                            checkpoints to those with a URL (tlog-witness); the others poll it (symbolon-witness).
//	                            Needs SYMBOLON_TLOG_SEED_FILE. Unset: none
//	SYMBOLON_IDP_ISSUERS        path of the IdP issuer file (spec/24 IP-13): the OpenID Connect issuers whose ID
//	                            tokens back sessions of orgs with the policy "IdP required", each with its JWK set
//	                            (inline or as a file), read at start. The server fetches nothing. Unset: none
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/version"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/push"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/telemetry"
	"github.com/WayneNani/symbolon/server/internal/translog"
)

func main() {
	os.Exit(realMain(context.Background(), os.Args[1:], os.Getenv, os.Stdout, os.Stderr, func(string) {}))
}

// realMain runs the command with its arguments (without the program name) and returns the exit code. ready
// receives the bound address once the server listens.
func realMain(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer,
	ready func(string)) int {
	if slices.Equal(args, []string{"healthcheck"}) {
		return healthcheck(ctx, getenv, stderr)
	}
	if slices.Equal(args, []string{"version"}) {
		_, _ = fmt.Fprintln(stdout, "symbolon-server "+version.Describe())
		return 0
	}
	log := telemetry.NewLogger(stderr)
	slog.SetDefault(log)
	log.InfoContext(ctx, "starting symbolon-server", "version", version.Version, "commit", version.Commit)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, getenv, log, ready); err != nil {
		log.Error("server stopped", "err", err)
		return 1
	}
	return 0
}

// healthcheck requests /healthz from the server listening at SYMBOLON_LISTEN_ADDR (an unspecified host such as
// 0.0.0.0 is asked on 127.0.0.1) and returns the exit code: 0 for 200, 1 otherwise. No proxy, 3 s timeout.
func healthcheck(ctx context.Context, getenv func(string) string, stderr io.Writer) int {
	addr := getenv("SYMBOLON_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if net.ParseIP(host).IsUnspecified() { // a nil IP (host name) is not unspecified
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/healthz", nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	res, err := client.Do(req)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintln(stderr, "healthcheck: status", res.StatusCode)
		return 1
	}
	return 0
}

// pushTick is how often the notifier looks for pending pings (spec/17 NT-15: their delay is 5 s, so a ping leaves
// between 5 and 7 s after the write that queued it).
const pushTick = 2 * time.Second

type config struct {
	dbURL      string
	origin     string
	listen     string
	rpID       string
	origins    []string
	opaque     []string
	proxies    string
	insecureDB bool
	shareDir   string
	requests   bool
	mail       bool
	quota      store.Quota // attachments
	items      store.Quota // item revisions
	push       []string
	pushLAN    bool
	pushRoots  *x509.CertPool
	tlog       tlogConfig
	idp        api.IdPIssuers
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		dbURL:      getenv("SYMBOLON_DATABASE_URL"),
		origin:     getenv("SYMBOLON_ORIGIN"),
		rpID:       getenv("SYMBOLON_RP_ID"),
		listen:     getenv("SYMBOLON_LISTEN_ADDR"),
		origins:    list(getenv("SYMBOLON_WEBAUTHN_ORIGINS")),
		opaque:     list(getenv("SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS")),
		proxies:    getenv("SYMBOLON_TRUSTED_PROXIES"),
		insecureDB: getenv("SYMBOLON_INSECURE_DB") == "true",
		shareDir:   getenv("SYMBOLON_SHARE_DIR"),
		pushLAN:    getenv("SYMBOLON_PUSH_ALLOW_PRIVATE") == "true",
	}
	if c.dbURL == "" {
		return c, errors.New("SYMBOLON_DATABASE_URL is required")
	}
	u, err := url.Parse(c.origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return c, errors.New("SYMBOLON_ORIGIN must be an https origin without path, e.g. https://vault.example.org")
	}
	if c.listen == "" {
		c.listen = "127.0.0.1:8080"
	}
	if c.requests, err = requestLinks(getenv("SYMBOLON_REQUEST_LINKS"), c.shareDir); err != nil {
		return c, err
	}
	if c.mail, err = onOff("SYMBOLON_MAIL_CONFIRM", getenv("SYMBOLON_MAIL_CONFIRM"), c.shareDir); err != nil {
		return c, err
	}
	if c.rpID == "" {
		c.rpID = auth.DefaultRPID
	}
	if rpid.Check(c.rpID) != nil {
		return c, errors.New("SYMBOLON_RP_ID must be a lowercase host name with at least two labels, without scheme, " +
			"port or path, e.g. passkey.example.org")
	}
	if len(c.origins) == 0 {
		c.origins = []string{rpid.Origin(c.rpID)}
	}
	if c.quota.Vault, err = quota(getenv, "SYMBOLON_ATTACHMENT_VAULT_QUOTA", store.DefaultVaultQuota); err != nil {
		return c, err
	}
	if c.quota.Account, err = quota(getenv, "SYMBOLON_ATTACHMENT_ACCOUNT_QUOTA", store.DefaultAccountQuota); err != nil {
		return c, err
	}
	if c.items.Vault, err = quota(getenv, "SYMBOLON_ITEM_VAULT_QUOTA", store.DefaultItemVaultQuota); err != nil {
		return c, err
	}
	if c.items.Account, err = quota(getenv, "SYMBOLON_ITEM_ACCOUNT_QUOTA", store.DefaultItemAccountQuota); err != nil {
		return c, err
	}
	if c.push, err = push.ParseOrigins(getenv("SYMBOLON_PUSH_ORIGINS")); err != nil {
		return c, fmt.Errorf("SYMBOLON_PUSH_ORIGINS: %w", err)
	}
	if c.pushRoots, err = pushRoots(getenv("SYMBOLON_PUSH_CA"), c.push, readFile); err != nil {
		return c, err
	}
	if c.tlog, err = transparency(getenv, c.origin, readFile); err != nil {
		return c, err
	}
	if c.idp, err = idpIssuers(getenv("SYMBOLON_IDP_ISSUERS"), readFile); err != nil {
		return c, err
	}
	return c, nil
}

// readFile reads the issuer file, the key-set files and the push CA bundle (a variable for the tests).
var readFile = os.ReadFile

// pushRoots reads SYMBOLON_PUSH_CA: the CA bundle of the push client (spec/17 NT-21); unset means the system roots.
// It needs push origins: a bundle without them would do nothing, which is a configuration mistake.
func pushRoots(path string, origins []string, read func(string) ([]byte, error)) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	if len(origins) == 0 {
		return nil, errors.New("SYMBOLON_PUSH_CA needs SYMBOLON_PUSH_ORIGINS")
	}
	b, err := read(path)
	if err != nil {
		return nil, fmt.Errorf("SYMBOLON_PUSH_CA: %w", err)
	}
	pool, err := push.ParseRoots(b)
	if err != nil {
		return nil, fmt.Errorf("SYMBOLON_PUSH_CA: %w", err)
	}
	return pool, nil
}

// idpIssuers reads SYMBOLON_IDP_ISSUERS: the path of the issuer file (spec/24 IP-13); unset means no issuer.
func idpIssuers(path string, read func(string) ([]byte, error)) (api.IdPIssuers, error) {
	if path == "" {
		return nil, nil
	}
	b, err := read(path)
	if err != nil {
		return nil, fmt.Errorf("SYMBOLON_IDP_ISSUERS: %w", err)
	}
	return api.ParseIdPIssuers(b, read)
}

// tlogConfig is the transparency log's part of the configuration (spec/20 §3).
type tlogConfig struct {
	origin    string
	key       *crypto.NoteSigner // nil: no seed
	lockDir   string
	interval  time.Duration
	witnesses []translog.Witness
}

// transparency reads the SYMBOLON_TLOG_ variables and SYMBOLON_WITNESSES.
func transparency(getenv func(string) string, server string, read func(string) ([]byte, error)) (tlogConfig, error) {
	c := tlogConfig{lockDir: getenv("SYMBOLON_TLOG_LOCK_DIR"), interval: translog.MinPushInterval}
	generation := uint64(1)
	var err error
	if v := getenv("SYMBOLON_TLOG_GENERATION"); v != "" {
		if generation, err = strconv.ParseUint(v, 10, 32); err != nil || generation == 0 {
			return c, errors.New("SYMBOLON_TLOG_GENERATION must be a number from 1")
		}
	}
	if c.origin, err = tlog.Origin(server, generation); err != nil {
		return c, errors.New("SYMBOLON_ORIGIN must name a DNS host in its ASCII form or an IP address (spec/20 CP-1)")
	}
	if v := getenv("SYMBOLON_TLOG_PUSH_INTERVAL"); v != "" {
		if c.interval, err = time.ParseDuration(v); err != nil || c.interval < translog.MinPushInterval {
			return c, errors.New("SYMBOLON_TLOG_PUSH_INTERVAL must be a duration of at least 15m")
		}
	}
	if c.witnesses, err = translog.ParseWitnesses(getenv("SYMBOLON_WITNESSES")); err != nil {
		return c, fmt.Errorf("SYMBOLON_WITNESSES: %w", err)
	}
	path := getenv("SYMBOLON_TLOG_SEED_FILE")
	if path == "" {
		if len(c.witnesses) > 0 {
			return c, errors.New("SYMBOLON_WITNESSES needs SYMBOLON_TLOG_SEED_FILE: witnesses co-sign only signed checkpoints")
		}
		return c, nil
	}
	if c.lockDir == "" {
		return c, errors.New("SYMBOLON_TLOG_SEED_FILE needs SYMBOLON_TLOG_LOCK_DIR")
	}
	seed, err := read(path)
	if err != nil {
		return c, fmt.Errorf("SYMBOLON_TLOG_SEED_FILE: %w", err)
	}
	defer crypto.Secret(seed).Wipe()
	if c.key, err = crypto.NewNoteSigner(c.origin, crypto.NoteEd25519, seed); err != nil {
		return c, errors.New("SYMBOLON_TLOG_SEED_FILE must hold exactly 32 random bytes")
	}
	return c, nil
}

// requestLinks reads SYMBOLON_REQUEST_LINKS: "on" needs the page directory, "" and "off" are off, anything else is an
// error (off by default, konzept 1.1).
func requestLinks(v, shareDir string) (bool, error) {
	return onOff("SYMBOLON_REQUEST_LINKS", v, shareDir)
}

// onOff reads a switch of the link pages: "on" needs the page directory, "" and "off" are off, anything else is an
// error (off by default, konzept 1.1).
func onOff(name, v, shareDir string) (bool, error) {
	switch v {
	case "", "off":
		return false, nil
	case "on":
	default:
		return false, fmt.Errorf(`%s must be "on" or "off"`, name)
	}
	if shareDir == "" {
		return false, fmt.Errorf("%s=on needs SYMBOLON_SHARE_DIR (the link pages)", name)
	}
	return true, nil
}

// quota reads a byte quota: unset is def, anything but a non-negative integer is an error.
func quota(getenv func(string) string, name string, def int64) (int64, error) {
	v := getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be a number of bytes", name)
	}
	if n < 0 {
		return 0, fmt.Errorf("%s must be a number of bytes", name)
	}
	return n, nil
}

func list(s string) []string {
	var out []string
	for f := range strings.SplitSeq(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// run serves until ctx ends. ready receives the bound address (tests listen on port 0).
func run(ctx context.Context, getenv func(string) string, log *slog.Logger, ready func(string)) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	proxies, err := ratelimit.ParsePrefixes(cfg.proxies)
	if err != nil {
		return fmt.Errorf("SYMBOLON_TRUSTED_PROXIES: %w", err)
	}
	wa, err := auth.NewWebAuthn(cfg.rpID, cfg.origins, cfg.opaque)
	if err != nil {
		return fmt.Errorf("webauthn: %w", err)
	}
	var page *sharePage
	if cfg.shareDir != "" {
		if page, err = loadSharePage(cfg.shareDir); err != nil {
			return err
		}
		if cfg.requests {
			if err = page.loadRequest(cfg.shareDir); err != nil {
				return err
			}
		}
		page.mail = cfg.mail
		log.InfoContext(ctx, "share links enabled", "request_links", cfg.requests, "mail_confirm", cfg.mail,
			"page_sha256", strings.Join(page.sums, ", "))
	}
	st, err := store.Open(ctx, cfg.dbURL, !cfg.insecureDB)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()
	if err := st.CheckSchema(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	auditPurge := time.NewTicker(logPurgeInterval)
	defer auditPurge.Stop()
	go purgeLogs(ctx, st.PurgeLogs, auditPurge.C, log)
	if page != nil {
		purge := time.NewTicker(5 * time.Minute)
		defer purge.Stop()
		go purgeShareLinks(ctx, page.purger(st), purge.C, log)
	}
	if len(cfg.push) > 0 {
		tick := time.NewTicker(pushTick)
		defer tick.Stop()
		n := push.New(push.Config{Store: st, Client: push.NewClient(cfg.pushLAN, cfg.pushRoots), Origins: cfg.push, Log: log})
		go n.Run(ctx, tick.C)
		log.InfoContext(ctx, "notifications enabled", "origins", strings.Join(cfg.push, ", "), "private", cfg.pushLAN,
			"own_ca", cfg.pushRoots != nil)
	}

	tl := translog.New(translog.Config{Store: st, Origin: cfg.tlog.origin, Key: cfg.tlog.key, Witnesses: cfg.tlog.witnesses})
	if cfg.tlog.key == nil {
		log.InfoContext(ctx, "transparency log: no log key (SYMBOLON_TLOG_SEED_FILE), checkpoints are not signed and "+
			"witnesses cannot co-sign", "origin", cfg.tlog.origin)
	} else {
		tick := time.NewTicker(translog.Tick)
		defer tick.Stop()
		go translog.NewSigner(tl, cfg.tlog.lockDir, cfg.tlog.interval, nil, log).Run(ctx, tick.C)
		log.InfoContext(ctx, "transparency log: signing checkpoints", "log_key", tl.LogKey(), "witnesses", len(cfg.tlog.witnesses))
	}
	if len(cfg.idp) > 0 {
		log.InfoContext(ctx, "IdP issuers", "count", len(cfg.idp))
	}
	handler := routes(st, wa, cfg.origin, proxies, page, cfg.quota, cfg.items, cfg.push, tl, cfg.idp, log)
	srv := newServer(handler, log)
	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}
	ready(ln.Addr().String())
	log.InfoContext(ctx, "listening", "addr", ln.Addr().String(), "rp_id", cfg.rpID)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// newServer returns the HTTP server with its limits.
func newServer(h http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(quietWriter{logger}, "", 0),
	}
}

// quietWriter replaces the HTTP server's error lines, which name the client address, by a fixed message. Of a panic in
// a handler it keeps where it happened: the source lines of the stack, which hold no data of a request.
type quietWriter struct{ logger *slog.Logger }

func (q quietWriter) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(p, []byte("http: panic serving ")) {
		q.logger.Warn("http server error (details withheld)")
		return len(p), nil
	}
	var at []string
	for line := range strings.Lines(string(p[max(0, bytes.LastIndex(p, []byte("\ngoroutine "))):])) {
		if source, ok := strings.CutPrefix(line, "\t"); ok {
			at = append(at, strings.TrimSpace(source))
		}
	}
	q.logger.Error("panic in an http handler (details withheld)", "at", at)
	return len(p), nil
}

// routes is the only place that mounts handlers: the Connect API, the health check and, with a page, the share-link
// recipient page; nothing else.
func routes(st *store.Store, wa *auth.WebAuthn, origin string, proxies []netip.Prefix, page *sharePage,
	quota, items store.Quota, pushOrigins []string, tl *translog.Log, idp api.IdPIssuers, log *slog.Logger) http.Handler {
	all := ratelimit.New(20, 200) // every request, per client address
	apiHandler := api.NewHandler(api.Config{
		Store: st, WebAuthn: wa, Origin: origin, Attachments: quota, Items: items, PushOrigins: pushOrigins, Log: tl,
		IdP:          idp,
		Requests:     all,
		Public:       ratelimit.New(1, 30), // per client address: 30 at once, then 1 per second
		ShareLinks:   page != nil,
		RequestLinks: page.requests(),
		MailConfirm:  page.mailConfirm(),
		ShareOpen:    ratelimit.New(1.0/6, 10), // per client address: 10 at once, then one per 6 s (SL-15, RL-15, MC-12)
	})
	authed := auth.Middleware(st, time.Now, apiHandler)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := st.Ping(r.Context()); err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	limit := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !all.Allow(ratelimit.ClientIPFrom(r.Context())) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	mux.Handle("POST /", limit(authed))
	if page != nil {
		for _, path := range page.paths() {
			pattern := "GET " + path
			if strings.HasSuffix(path, "/") {
				pattern += "{$}"
			}
			mux.Handle(pattern, limit(page.handler(path, origin)))
		}
	}
	return telemetry.Middleware(log, ratelimit.Middleware(proxies, mux))
}
