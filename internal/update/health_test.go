package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
)

const day = 24 * time.Hour

// offerOn runs the automatic check at the time now and returns the dialogs.
func (f *fixture) offerOn(t *testing.T, now time.Time) []string {
	t.Helper()
	cfg := f.cfg
	cfg.Now = func() time.Time { return now }
	p := &prompter{}
	_ = Offer(context.Background(), cfg, day, func() (string, error) { return f.exe, nil }, p)
	return p.log
}

// TestOverdue (UP-16): checks that fail for a week without an alarming error warn, at most once a day; one success
// ends it.
func TestOverdue(t *testing.T) {
	f := newFixture(t)
	good := f.cfg.MetadataURL
	down := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "x", http.StatusServiceUnavailable)
	}))
	defer down.Close()
	start := f.repo.Now
	if log := f.offerOn(t, start); strings.Join(log, "|") != "ask Update available" {
		t.Fatal(log)
	}
	f.cfg.MetadataURL, f.cfg.HTTP = down.URL+"/", down.Client()
	for d := 1; d <= 9; d++ {
		now := start.Add(time.Duration(d) * day)
		log := f.offerOn(t, now)
		if d < 7 {
			if len(log) != 0 {
				t.Fatalf("day %d: %v", d, log)
			}
			continue
		}
		if len(log) != 1 || !strings.HasPrefix(log[0], "warn No update check for a while: No update check has succeeded since "+
			start.Format(time.DateOnly)+"; ") || !strings.Contains(log[0], "harmless if the device was offline") ||
			!strings.Contains(log[0], "503") {
			t.Fatalf("day %d: %v", d, log)
		}
		if log := f.offerOn(t, now.Add(day-time.Second)); len(log) != 0 {
			t.Fatalf("day %d: warned twice: %v", d, log)
		}
	}
	// A success resets the count; the next failure is the first again.
	f.repo.Now = start.Add(10 * day)
	f.repo.Publish()
	f.cfg.MetadataURL, f.cfg.HTTP = good, f.srv.Client()
	if log := f.offerOn(t, f.repo.Now); strings.Join(log, "|") != "ask Update available" {
		t.Fatal(log)
	}
	f.cfg.MetadataURL, f.cfg.HTTP = down.URL+"/", down.Client()
	if log := f.offerOn(t, f.repo.Now.Add(8*day)); len(log) != 0 {
		t.Fatal(log)
	}
}

// TestUnreadableMetadata (UP-14): metadata that does not parse or is too large warns at the first check.
func TestUnreadableMetadata(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":  "<html>Sign in</html>",
		"too large": strings.Repeat(" ", tuf.MaxTimestampSize+1),
	} {
		f := newFixture(t)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if strings.HasSuffix(q.URL.Path, tuf.TimestampFile) {
				_, _ = w.Write([]byte(body))
				return
			}
			http.NotFound(w, q)
		}))
		f.cfg.MetadataURL, f.cfg.HTTP = srv.URL+"/", srv.Client()
		log := f.offerOn(t, f.repo.Now)
		srv.Close()
		if len(log) != 1 || !strings.HasPrefix(log[0], "warn Update check failed: The update metadata did not verify") {
			t.Errorf("%s: %v", name, log)
		}
	}
}

// TestHealth: what counts as overdue.
func TestHealth(t *testing.T) {
	u := func(dir string, now time.Time) *Updater {
		return &Updater{cfg: Config{StateDir: dir, MetadataURL: "https://u/", Current: "1.0.0",
			Now: func() time.Time { return now }}}
	}
	type step struct {
		at time.Duration
		ok bool
	}
	for name, tc := range map[string]struct {
		steps []step
		want  string // part of the warning after the last step, "" for none
	}{
		"nothing recorded":                    {nil, ""},
		"daily failures":                      {[]step{{0, true}, {5 * day, false}, {6 * day, false}, {7 * day, false}}, "since 2026-"},
		"a second early":                      {[]step{{0, true}, {5 * day, false}, {6 * day, false}, {7*day - time.Second, false}}, ""},
		"first failure after a long time off": {[]step{{0, true}, {60 * day, false}}, ""},
		"second start after a long time off":  {[]step{{0, true}, {60 * day, false}, {61 * day, false}}, ""},
		"many failures on two days": {[]step{{0, true}, {60 * day, false}, {60*day + time.Hour, false}, {60*day + 2*time.Hour, false},
			{61 * day, false}, {61*day + time.Hour, false}}, ""},
		"started once a week":   {[]step{{0, true}, {7 * day, false}, {14 * day, false}, {21 * day, false}}, "failed on 3 days"},
		"success in between":    {[]step{{0, true}, {6 * day, false}, {7 * day, true}, {8 * day, false}, {9 * day, false}, {10 * day, false}}, ""},
		"never a success":       {[]step{{0, false}, {day, false}, {7 * day, false}}, "on this installation (first attempt 2026-"},
		"never, first days":     {[]step{{0, false}, {day, false}, {2 * day, false}}, ""},
		"clock was in 100 days": {[]step{{100 * day, true}, {0, false}, {day, false}, {7 * day, false}}, "failed on 3 days"},
	} {
		dir := filepath.Join(t.TempDir(), "state")
		now := t0
		for _, s := range tc.steps {
			now = t0.Add(s.at)
			if s.ok {
				health{Since: now}.save(dir)
			} else {
				loadHealth(dir).failed(now).save(dir)
			}
		}
		got := u(dir, now).Overdue()
		if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A damaged record starts anew.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, healthFile), []byte(`{"since":"2020-01-01T00:00:00Z","days":9`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := u(dir, t0).Overdue(); got != "" {
		t.Fatal(got)
	}
}

// TestCheckCutOff: a check that never ends (a mirror that keeps the connection open until the program is closed)
// counts as failed.
func TestCheckCutOff(t *testing.T) {
	f := newFixture(t)
	arrived := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, q *http.Request) {
		arrived <- struct{}{}
		<-q.Context().Done()
	}))
	defer srv.Close()
	f.cfg.MetadataURL, f.cfg.HTTP = srv.URL+"/", srv.Client()
	u := f.updater(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { _, err := u.Check(ctx); done <- err }()
	<-arrived
	if h := loadHealth(f.cfg.StateDir); h.Days != 1 || !h.Never {
		t.Errorf("%+v", h)
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("no error")
	}
}
