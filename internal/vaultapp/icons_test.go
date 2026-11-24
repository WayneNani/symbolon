package vaultapp

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"image"
	"image/color"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/icons"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// iconService is a fake icon service (spec/19 §3) that records every request.
type iconService struct {
	t   *testing.T
	srv *httptest.Server
	mu  stdsync.Mutex
	// reqs are the hosts of each request; headers the headers of each request.
	reqs    [][]string
	headers []http.Header
	// reply overrides the answer when set.
	reply  func(w http.ResponseWriter, hosts []string)
	during func() // runs while a request is served
}

func iconPNG(c color.Color) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, icons.Size, icons.Size))
	for i := range icons.Size {
		img.Set(i, 0, c)
	}
	return icons.Encode(img)
}

func newIconService(t *testing.T) *iconService {
	f := &iconService{t: t}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hosts, err := icons.DecodeRequest(body)
		if r.URL.Path != "/v1/icons" || r.Method != http.MethodPost || err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, hosts)
		f.headers = append(f.headers, r.Header.Clone())
		reply, during := f.reply, f.during
		f.mu.Unlock()
		if during != nil {
			during()
		}
		if reply != nil {
			reply(w, hosts)
			return
		}
		var out []icons.Icon
		for _, h := range hosts {
			if h != "noicon.example.org" {
				out = append(out, icons.Icon{Host: h, PNG: iconPNG(color.NRGBA{R: 200, A: 255})})
			}
		}
		_, _ = w.Write(icons.EncodeResponse(out))
	}))
	f.srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the untrusted-certificate test fails handshakes
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *iconService) requests() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func (f *iconService) roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(f.srv.Certificate())
	return p
}

// iconDesk returns a paired app with items of several kinds and a fake icon service it trusts.
func iconDesk(t *testing.T) (*world, *desk, *iconService) {
	w := newWorld(t)
	pv := w.phone.personal()
	for _, u := range [][]string{
		{"https://shop.example.org/cart?id=1"},
		{"androidapp://com.example.app", "https://user:pw@noicon.example.org:8443/x"},
		{"https://nas.local/"},
		{"https://10.0.0.1/"},
	} {
		w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: u[0], URLs: u})
	}
	w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "note", Notes: "https://secret.example.org"})
	x := w.desk()
	x.pair()
	f := newIconService(t)
	x.app.cfg.IconRoots = f.roots()
	return w, x, f
}

func (x *desk) itemIDs() []string {
	x.w.t.Helper()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "all"})
	must(x.w.t, err)
	var ids []string
	for _, it := range list {
		ids = append(ids, it.ID)
	}
	return ids
}

func TestIconsOffByDefault(t *testing.T) {
	_, x, f := iconDesk(t)
	s, err := x.b.GetIconSettings()
	must(t, err)
	if s.Enabled || s.Service != "" {
		t.Fatalf("%+v", s)
	}
	n, err := x.b.RefreshIcons()
	must(t, err)
	got, err := x.b.GetItemIcons(x.itemIDs())
	must(t, err)
	if n != 0 || len(got) != 0 || len(f.requests()) != 0 {
		t.Fatal("icons while off")
	}
	wantCode(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: "http://icons.example.org"}), CodeInvalid)
	wantCode(t, x.b.SetIconSettings(IconSettings{Enabled: true}), CodeInvalid)
	x.app.Lock()
	_, err = x.b.GetIconSettings()
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.SetIconSettings(IconSettings{}), CodeLocked)
	_, err = x.b.GetItemIcons(nil)
	wantCode(t, err, CodeLocked)
	_, err = x.b.RefreshIcons()
	wantCode(t, err, CodeLocked)
}

func TestIconsRefresh(t *testing.T) {
	w, x, f := iconDesk(t)
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL + "/"}))
	s, err := x.b.GetIconSettings()
	must(t, err)
	if !s.Enabled || s.Service != f.srv.URL {
		t.Fatalf("%+v", s)
	}
	n, err := x.b.RefreshIcons()
	must(t, err)
	// Only the hosts of urls, without path, port, query or user info; internal names and addresses stay (IC-1, IC-2).
	if reqs := f.requests(); n != 2 || len(reqs) != 1 || !slices.Equal(reqs[0], []string{"noicon.example.org", "shop.example.org"}) {
		t.Fatalf("n %d, requests %v", n, reqs)
	}
	// No account context (IC-6).
	h := f.headers[0]
	for k := range h {
		switch k {
		case "Content-Type", "User-Agent", "Content-Length":
		default:
			t.Errorf("header %s sent", k)
		}
	}
	if h.Get("User-Agent") != "symbolon" || h.Get("Content-Type") != "application/cbor" {
		t.Fatal(h)
	}
	ids := x.itemIDs()
	got, err := x.b.GetItemIcons(append(ids, "bad-id"))
	must(t, err)
	if len(got) != 1 {
		t.Fatalf("icons %v", got)
	}
	for _, v := range got {
		b, err := base64.StdEncoding.DecodeString(v)
		must(t, err)
		if c, err := icons.Canonical(b); err != nil || !bytes.Equal(c, b) {
			t.Fatal("not the client's encoding")
		}
	}
	// Throttled within the hour; after it nothing is due (both entries fresh); after NoneTTL the "no icon" host.
	n, err = x.b.RefreshIcons()
	must(t, err)
	w.clock.advance(2 * time.Hour)
	must(t, x.b.Unlock()) // the idle lock fired
	n2, err := x.b.RefreshIcons()
	must(t, err)
	if n != 0 || n2 != 0 || len(f.requests()) != 1 {
		t.Fatal("refreshed again", n, n2)
	}
	w.clock.advance(icons.NoneTTL * time.Second)
	must(t, x.b.Unlock())
	n, err = x.b.RefreshIcons()
	must(t, err)
	if reqs := f.requests(); n != 1 || len(reqs) != 2 || !slices.Equal(reqs[1], []string{"noicon.example.org"}) {
		t.Fatal(reqs)
	}
	// The icons survive a lock (in the icon file); switching off deletes them.
	x.app.Lock()
	must(t, x.b.Unlock())
	got, err = x.b.GetItemIcons(ids)
	must(t, err)
	if len(got) != 1 {
		t.Fatal("icons lost over a lock")
	}
	must(t, x.b.SetIconSettings(IconSettings{}))
	got, err = x.b.GetItemIcons(ids)
	must(t, err)
	if len(got) != 0 {
		t.Fatal("icons kept after switching off")
	}
	x.app.Lock()
	must(t, x.b.Unlock())
	if s, _ := x.b.GetIconSettings(); s.Enabled {
		t.Fatal("still on")
	}
}

func TestIconsBatches(t *testing.T) {
	w := newWorld(t)
	for i := range icons.MaxHosts + 3 {
		w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "x",
			URLs: []string{"https://h" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + ".example.org"}})
	}
	x := w.desk()
	x.pair()
	f := newIconService(t)
	x.app.cfg.IconRoots = f.roots()
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
	n, err := x.b.RefreshIcons()
	must(t, err)
	reqs := f.requests()
	if n != icons.MaxHosts+3 || len(reqs) != 2 || len(reqs[0]) != icons.MaxHosts || len(reqs[1]) != 3 {
		t.Fatal(n, len(reqs))
	}
}

func TestIconsBadService(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, hosts []string){
		"status": func(w http.ResponseWriter, _ []string) { http.Error(w, "no", http.StatusServiceUnavailable) },
		"garbage": func(w http.ResponseWriter, _ []string) {
			_, _ = w.Write(make([]byte, icons.ResponseBlock))
		},
		"not asked": func(w http.ResponseWriter, _ []string) {
			_, _ = w.Write(icons.EncodeResponse([]icons.Icon{{Host: "evil.example.org", PNG: iconPNG(color.Black)}}))
		},
		"svg": func(w http.ResponseWriter, hosts []string) {
			_, _ = w.Write(icons.EncodeResponse([]icons.Icon{{Host: hosts[0], PNG: []byte("<svg/>")}}))
		},
		"too large": func(w http.ResponseWriter, _ []string) {
			_, _ = w.Write(make([]byte, icons.MaxResponse+icons.ResponseBlock))
		},
		"cut": func(w http.ResponseWriter, _ []string) {
			w.Header().Set("Content-Length", "100000")
			_, _ = w.Write([]byte{1})
		},
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			_, x, f := iconDesk(t)
			f.reply = reply
			must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
			_, err := x.b.RefreshIcons()
			wantCode(t, err, CodeUnavailable)
			got, err := x.b.GetItemIcons(x.itemIDs())
			must(t, err)
			if len(got) != 0 {
				t.Fatal("cached from a bad response")
			}
		})
	}
	// An unreachable service and an untrusted certificate.
	_, x, f := iconDesk(t)
	x.app.cfg.IconRoots = x509.NewCertPool()
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
	_, err := x.b.RefreshIcons()
	wantCode(t, err, CodeUnavailable)
	if len(f.requests()) != 0 {
		t.Fatal("request over an untrusted connection")
	}
}

// TestIconsPartialFailure: the first batch is stored, the failed one is retried after the hour.
func TestIconsPartialFailure(t *testing.T) {
	w := newWorld(t)
	for i := range icons.MaxHosts + 1 {
		w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "x",
			URLs: []string{"https://h" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + ".example.org"}})
	}
	x := w.desk()
	x.pair()
	f := newIconService(t)
	x.app.cfg.IconRoots = f.roots()
	calls := 0
	f.reply = func(rw http.ResponseWriter, hosts []string) {
		calls++
		if calls == 2 {
			http.Error(rw, "no", http.StatusInternalServerError)
			return
		}
		var out []icons.Icon
		for _, h := range hosts {
			out = append(out, icons.Icon{Host: h, PNG: iconPNG(color.White)})
		}
		_, _ = rw.Write(icons.EncodeResponse(out))
	}
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
	_, err := x.b.RefreshIcons()
	wantCode(t, err, CodeUnavailable)
	got, _ := x.b.GetItemIcons(x.itemIDs())
	if len(got) != icons.MaxHosts {
		t.Fatal(len(got))
	}
	w.clock.advance(2 * time.Hour)
	must(t, x.b.Unlock())
	n, err := x.b.RefreshIcons()
	must(t, err)
	if n != 1 {
		t.Fatal(n)
	}
}

// TestIconsLockDuringRefresh (IC-13): a lock while the request runs stores nothing; so does a change of service.
func TestIconsLockDuringRefresh(t *testing.T) {
	_, x, f := iconDesk(t)
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
	f.during = func() { x.app.Lock() }
	_, err := x.b.RefreshIcons()
	wantCode(t, err, CodeLocked)
	f.during = func() {
		x.app.Lock()
		must(t, x.app.Unlock(t.Context()))
	}
	must(t, x.b.Unlock())
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
	n, err := x.b.RefreshIcons()
	must(t, err)
	got, _ := x.b.GetItemIcons(x.itemIDs())
	if n != 2 || len(got) != 0 {
		t.Fatal("stored after a lock", n, len(got))
	}
	f.during = func() {
		_ = x.b.SetIconSettings(IconSettings{Enabled: true, Service: "https://other.example.org"})
	}
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
	_, err = x.b.RefreshIcons()
	must(t, err)
	got, _ = x.b.GetItemIcons(x.itemIDs())
	if len(got) != 0 {
		t.Fatal("stored for another service")
	}
}

// TestIconsOrgPolicy (IC-4): an org vault with icons "forbid" sends none of its hosts; "allow" does.
func TestIconsOrgPolicy(t *testing.T) {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	org := ref.Org
	v, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultShared, &org)
	must(t, err)
	ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "team", URLs: []string{"https://team.example.org"}})
	ph.put(ph.personal(), logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "own", URLs: []string{"https://own.example.org"}})
	p := logs.DefaultPolicy()
	p.Icons = logs.IconsForbid
	_, err = ph.eng.SetPolicy(ctx, ph.d, org, p)
	must(t, err)
	x := w.desk()
	x.pair()
	_, err = x.b.SyncNow()
	must(t, err)
	f := newIconService(t)
	x.app.cfg.IconRoots = f.roots()
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
	_, err = x.b.RefreshIcons()
	must(t, err)
	if reqs := f.requests(); len(reqs) != 1 || !slices.Equal(reqs[0], []string{"own.example.org"}) {
		t.Fatal(reqs)
	}
	p.Icons = logs.IconsAllow
	_, err = ph.eng.SetPolicy(ctx, ph.d, org, p)
	must(t, err)
	_, err = x.b.SyncNow()
	must(t, err)
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL})) // resets the hour
	_, err = x.b.RefreshIcons()
	must(t, err)
	if reqs := f.requests(); len(reqs) != 2 || !slices.Equal(reqs[1], []string{"team.example.org"}) {
		t.Fatal(reqs)
	}
}

func TestIconHostOfTrashedItem(t *testing.T) {
	e := &entry{plain: &items.Plain{Type: items.TypeLogin, URLs: []string{"https://a.example.org"}, Trashed: 1}}
	if _, ok := iconHost(e); ok {
		t.Fatal("trashed item has an icon host")
	}
}

// A redirect is not followed (IC-6): the request ends at the 3xx answer.
func TestIconsNoRedirect(t *testing.T) {
	_, x, f := iconDesk(t)
	other := newIconService(t)
	f.reply = func(w http.ResponseWriter, _ []string) {
		w.Header().Set("Location", other.srv.URL+"/v1/icons")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}
	must(t, x.b.SetIconSettings(IconSettings{Enabled: true, Service: f.srv.URL}))
	_, err := x.b.RefreshIcons()
	wantCode(t, err, CodeUnavailable)
	if len(other.requests()) != 0 {
		t.Fatal("redirect followed")
	}
}

// A vault whose policy the engine does not hold counts as "forbid" (IC-4).
func TestIconsUnknownVault(t *testing.T) {
	_, x, _ := iconDesk(t)
	ok, err := with(x.app, func(s *session) (bool, error) { return s.iconsAllowed(logs.NewID()), nil })
	must(t, err)
	if ok {
		t.Fatal("icons allowed for an unknown vault")
	}
}
