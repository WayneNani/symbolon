package vaultapp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/WayneNani/symbolon/core/icons"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Website icons (spec/19, AP 3.11). The device's switch, the icon service's origin and the cached icons live in
// the icon file beside the client state (IC-11, 07 CS-15), opened with the session and dropped on lock (IC-13).
// Only the icon host of an item's URLs (core/icons, IC-1, IC-2) of a vault whose policy allows icons (IC-4) is
// ever sent, in the background refresh (IC-8) and with an HTTP client of its own that carries no account context
// (IC-6). The UI receives the client's own PNG encodings as base64 (IC-10, IC-12).

const (
	iconTimeout       = 30 * time.Second
	iconRefreshPeriod = time.Hour
	iconPath          = "/v1/icons"
	iconUserAgent     = "symbolon"
)

// errIconService is a failed request to the icon service. Its message names no host and no URL.
var errIconService = fmt.Errorf("%w: the icon service did not answer as expected", CodeUnavailable)

// IconSettings is the device's icon switch (IC-5): Service is the origin of the icon service, "" when off.
type IconSettings struct {
	Enabled bool   `json:"enabled"`
	Service string `json:"service"`
}

// ItemIcons maps item ids to the base64 of their icon's PNG.
type ItemIcons map[string]string

// newIconClient returns the HTTP client of the icon service (IC-6): TLS 1.2 or newer with roots (nil: the system
// roots), no proxy, no cookies, no redirects, no compression, 30 s per request.
func newIconClient(roots *x509.CertPool) *http.Client {
	t := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   iconTimeout,
		ResponseHeaderTimeout: iconTimeout,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          1,
		IdleConnTimeout:       iconTimeout,
	}
	return &http.Client{Transport: t, Timeout: iconTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// iconCache returns the opened icon file of the session (an empty, switched-off cache without a file or when the
// file does not open, IC-11).
func (s *session) iconCache() *icons.Cache {
	if s.icons != nil {
		return s.icons
	}
	b, _ := s.app.files().Load(icons.CacheFile) // missing or unreadable: nil, so icons are off
	c, err := icons.OpenCache(s.sk, items.ID(s.rec.Authority), b)
	invariant(err) // K_state has 32 bytes
	s.icons = c
	return c
}

// iconHosts returns the icon host of every listed item whose vault allows icons (IC-3, IC-4); the icon service learns
// nothing of a stopped vault (releasable).
func (s *session) iconHosts() map[key]string {
	allowed := map[logs.ID]bool{}
	out := map[key]string{}
	for _, e := range s.releasable() {
		ok, seen := allowed[e.vault]
		if !seen {
			ok = s.iconsAllowed(e.vault)
			allowed[e.vault] = ok
		}
		if !ok {
			continue
		}
		if h, found := iconHost(e); found {
			out[e.key] = h
		}
	}
	return out
}

// iconsAllowed applies the org policy (IC-4): an account-owned vault allows icons, an org vault only with icons
// "allow"; a vault whose policy is unknown or unsupported counts as "forbid".
func (s *session) iconsAllowed(v logs.ID) bool {
	p, err := s.eng.HeldPolicy(v)
	if err != nil {
		return false
	}
	if p == nil {
		return true
	}
	return p.Icons == logs.IconsAllow
}

// iconHost is the icon host of an item's first URL that has one (IC-1); live, supported items only (IC-3).
func iconHost(e *entry) (string, bool) {
	if inTrash(e) {
		return "", false
	}
	for _, u := range e.plain.NetworkURLs() { // nil for unsupported items (IT-9)
		if h, ok := icons.Host(u); ok {
			return h, true
		}
	}
	return "", false
}

// keepHosts is the set of hosts the icon file keeps (IC-11).
func keepHosts(hosts map[key]string) map[string]bool {
	keep := map[string]bool{}
	for _, h := range hosts {
		keep[h] = true
	}
	return keep
}

// saveIcons writes the icon file with the entries of the current hosts.
func (s *session) saveIcons(hosts map[key]string) error {
	return s.app.files().Save(icons.CacheFile, s.iconCache().Seal(keepHosts(hosts)))
}

// iconSettings is GetIconSettings.
func (s *session) iconSettings() IconSettings {
	svc := s.iconCache().Service()
	return IconSettings{Enabled: svc != "", Service: svc}
}

// setIconSettings is SetIconSettings (IC-5): off deletes the cached icons, on needs an https origin.
func (s *session) setIconSettings(in IconSettings) error {
	origin := ""
	if in.Enabled {
		origin = in.Service
		if origin == "" {
			return CodeInvalid
		}
	}
	if err := s.iconCache().SetService(origin); err != nil {
		return CodeInvalid
	}
	s.iconsRefreshed = time.Time{} // the next refresh runs at once
	return s.saveIcons(s.iconHosts())
}

// itemIcons is GetItemIcons: the cached icons of the listed items that have one (IC-12). It sends nothing.
func (s *session) itemIcons(ids []string) ItemIcons {
	out := ItemIcons{}
	hosts := s.iconHosts()
	c := s.iconCache()
	for _, id := range ids {
		k, err := parseItemID(id)
		if err != nil {
			continue
		}
		h, ok := hosts[k]
		if !ok {
			continue
		}
		if png, ok := c.PNG(h); ok {
			out[id] = base64.StdEncoding.EncodeToString(png)
		}
	}
	return out
}

// iconJob is a refresh prepared under the mutex and run without it.
type iconJob struct {
	s       *session
	service string
	due     []string
	client  *http.Client
}

// RefreshIcons fetches the icons of the hosts without a fresh cache entry (IC-8), at most once per
// iconRefreshPeriod, and returns how many hosts it asked for. The requests run outside the mutex; a lock or a
// change of the service meanwhile discards the result (IC-13).
func (a *App) RefreshIcons(ctx context.Context) (int, error) {
	job, err := with(a, a.prepareIcons)
	if err != nil {
		return 0, err
	}
	if len(job.due) == 0 {
		return 0, nil
	}
	got := map[string][]byte{}
	var ferr error
	asked := job.due
	for start := 0; start < len(job.due); start += icons.MaxHosts {
		batch := job.due[start:min(start+icons.MaxHosts, len(job.due))]
		res, err := fetchIcons(ctx, job.client, job.service, batch)
		if err != nil {
			ferr = err
			asked = job.due[:start]
			break
		}
		for h, p := range res {
			got[h] = p
		}
	}
	_, err = with(a, func(s *session) (struct{}, error) { return struct{}{}, a.storeIcons(s, job, asked, got) })
	if err != nil {
		return 0, err
	}
	return len(job.due), ferr
}

// prepareIcons decides whether a refresh is due and which hosts it asks for.
func (a *App) prepareIcons(s *session) (iconJob, error) {
	c := s.iconCache()
	now := a.cfg.Clock.Now()
	if now.Sub(s.iconsRefreshed) < iconRefreshPeriod {
		return iconJob{}, nil
	}
	var hosts []string
	for _, h := range s.iconHosts() {
		hosts = append(hosts, h)
	}
	due := c.Due(hosts, a.now()) // none when icons are off
	if len(due) == 0 {
		return iconJob{}, nil
	}
	s.iconsRefreshed = now
	if a.iconClient == nil {
		a.iconClient = newIconClient(a.cfg.IconRoots)
	}
	return iconJob{s: s, service: c.Service(), due: due, client: a.iconClient}, nil
}

// storeIcons records the results of a refresh unless the session or the service changed meanwhile. Hosts that were
// asked for and are not in the response have no icon (IC-9).
func (a *App) storeIcons(s *session, job iconJob, asked []string, got map[string][]byte) error {
	if s != job.s {
		return nil // locked (and maybe unlocked again) meanwhile: store nothing (IC-13)
	}
	c := s.iconCache()
	if c.Service() != job.service {
		return nil
	}
	now := a.now()
	for _, h := range asked {
		c.Put(h, got[h], now)
	}
	return s.saveIcons(s.iconHosts())
}

// fetchIcons sends one request (IC-7) and checks the response (IC-9, IC-10).
func fetchIcons(ctx context.Context, client *http.Client, service string, hosts []string) (map[string][]byte, error) {
	body, err := icons.EncodeRequest(hosts)
	invariant(err) // the hosts passed icons.Host and are at most MaxHosts
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, service+iconPath, bytes.NewReader(body))
	invariant(err) // the origin passed icons.ParseOrigin
	req.Header = http.Header{"Content-Type": {"application/cbor"}, "User-Agent": {iconUserAgent}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errIconService
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errIconService
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, icons.MaxResponse+1))
	if err != nil {
		return nil, errIconService
	}
	res, err := icons.DecodeResponse(b, hosts) // also refuses more than MaxResponse bytes
	if err != nil {
		return nil, errIconService
	}
	return res, nil
}

// GetIconSettings returns the device's icon switch and the icon service's origin (spec/19 IC-5).
func (b *Bindings) GetIconSettings() (IconSettings, error) {
	return on(b, func(_ context.Context, s *session) (IconSettings, error) { return s.iconSettings(), nil })
}

// SetIconSettings switches icons on with an https origin or off (IC-5); an invalid origin is CodeInvalid.
func (b *Bindings) SetIconSettings(in IconSettings) error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) { return struct{}{}, s.setIconSettings(in) })
	return err
}

// GetItemIcons returns the cached icons of the given items as base64 PNG (IC-12); it never sends a request.
func (b *Bindings) GetItemIcons(itemIDs []string) (ItemIcons, error) {
	return on(b, func(_ context.Context, s *session) (ItemIcons, error) { return s.itemIcons(itemIDs), nil })
}

// RefreshIcons runs the background refresh (IC-8) and returns the number of hosts asked for.
func (b *Bindings) RefreshIcons() (int, error) { return run(b, b.app.RefreshIcons) }
