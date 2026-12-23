package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type prompter struct {
	answer bool
	log    []string
}

func (p *prompter) Ask(title, _ string) bool { p.log = append(p.log, "ask "+title); return p.answer }
func (p *prompter) Inform(title, _ string)   { p.log = append(p.log, "inform "+title) }
func (p *prompter) Warn(title, msg string)   { p.log = append(p.log, "warn "+title+": "+msg) }

func TestOffer(t *testing.T) {
	f := newFixture(t)
	exe := func() (string, error) { return f.exe, nil }
	ctx := context.Background()

	// Declined: asked once, nothing installed, and not asked again within the interval.
	p := &prompter{}
	if err := Offer(ctx, f.cfg, time.Hour, exe, p); err != nil {
		t.Fatal(err)
	}
	if err := Offer(ctx, f.cfg, time.Hour, exe, p); err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.log, "|") != "ask Update available" || content(t, f.exe) != string(binary("1.0.0")) {
		t.Fatal(p.log)
	}

	// Accepted after the interval.
	f.repo.Now = f.repo.Now.Add(time.Hour)
	p = &prompter{answer: true}
	if err := Offer(ctx, f.cfg, time.Hour, exe, p); err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.log, "|") != "ask Update available|inform Update installed" || content(t, f.exe) != string(binary("1.1.0")) {
		t.Fatal(p.log)
	}

	// Up to date: no dialog.
	f.cfg.Current = "1.1.0"
	f.repo.Now = f.repo.Now.Add(time.Hour)
	p = &prompter{answer: true}
	if err := Offer(ctx, f.cfg, time.Hour, exe, p); err != nil || len(p.log) != 0 {
		t.Fatal(err, p.log)
	}
}

func TestOfferSkips(t *testing.T) {
	f := newFixture(t)
	exe := func() (string, error) { return f.exe, nil }
	for name, mutate := range map[string]func(c *Config){
		"flatpak": func(c *Config) { c.Getenv = func(k string) string { return map[string]string{"FLATPAK_ID": "x"}[k] } },
		"off": func(c *Config) {
			c.Getenv = func(k string) string { return map[string]string{"SYMBOLON_UPDATE_CHECK": "off"}[k] }
		},
		"dev": func(c *Config) { c.Current = "dev" },
	} {
		cfg := f.cfg
		mutate(&cfg)
		p := &prompter{answer: true}
		if err := Offer(context.Background(), cfg, time.Hour, exe, p); err != nil || len(p.log) != 0 {
			t.Fatal(name, err, p.log)
		}
		if _, err := os.Stat(filepath.Join(cfg.StateDir, "last-check")); err == nil {
			t.Fatal(name, "checked")
		}
	}
	cfg := f.cfg
	cfg.Root = []byte{}
	if err := Offer(context.Background(), cfg, time.Hour, exe, &prompter{}); !errors.Is(err, ErrNotConfigured) {
		t.Fatal(err)
	}
}

func TestOfferFailures(t *testing.T) {
	ctx := context.Background()
	// Frozen metadata: a warning.
	f := newFixture(t)
	f.repo.Now = f.repo.Now.Add(48 * time.Hour)
	p := &prompter{}
	if err := Offer(ctx, f.cfg, time.Hour, func() (string, error) { return f.exe, nil }, p); err == nil ||
		len(p.log) != 1 || !strings.HasPrefix(p.log[0], "warn Update check failed") {
		t.Fatal(err, p.log)
	}
	// Stale targets (UP-15): a warning, then the check goes on.
	f = newFixture(t)
	f.repo.Now = f.repo.Now.Add(f.repo.TargetsTTL - StaleTargets + time.Hour)
	f.repo.Publish()
	p = &prompter{}
	if err := Offer(ctx, f.cfg, time.Hour, func() (string, error) { return f.exe, nil }, p); err != nil ||
		len(p.log) != 2 || !strings.HasPrefix(p.log[0], "warn Update information is old") ||
		p.log[1] != "ask Update available" {
		t.Fatal(err, p.log)
	}
	// The mirror is down: no dialog.
	f = newFixture(t)
	f.srv.Close()
	p = &prompter{}
	if err := Offer(ctx, f.cfg, time.Hour, func() (string, error) { return f.exe, nil }, p); err == nil || len(p.log) != 0 {
		t.Fatal(err, p.log)
	}
	// The state directory cannot be written.
	f = newFixture(t)
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg.StateDir = file
	p = &prompter{}
	if err := Offer(ctx, f.cfg, time.Hour, func() (string, error) { return f.exe, nil }, p); err == nil ||
		len(p.log) != 1 || !strings.Contains(p.log[0], "cannot record its update checks") {
		t.Fatal("state below a file", err, p.log)
	}
	// The executable's path is unknown, or the installation fails: a warning, the old version stays.
	for _, exe := range []func() (string, error){
		func() (string, error) { return "", errors.New("no path") },
		func() (string, error) { return filepath.Join(t.TempDir(), "missing"), nil },
	} {
		f = newFixture(t)
		p = &prompter{answer: true}
		if err := Offer(ctx, f.cfg, time.Hour, exe, p); err == nil || len(p.log) != 2 || !strings.HasPrefix(p.log[1], "warn Update failed") {
			t.Fatal(err, p.log)
		}
	}
}
