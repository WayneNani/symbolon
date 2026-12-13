package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/internal/broker/tokens"
)

// lastAudit returns the last audit line of the scene.
func (s *agentScene) lastAudit() map[string]any {
	s.t.Helper()
	lines := strings.Split(strings.TrimSpace(s.audit.String()), "\n")
	var m map[string]any
	ok(s.t, json.Unmarshal([]byte(lines[len(lines)-1]), &m))
	return m
}

// TestAgentMintTokens: the Proxmox VE, Cloudflare and OAuth 2.0 refresh token adapters through /v1/agent with the
// ttl of BR-42, the audit reference of BR-44 and the rotation flag.
func TestAgentMintTokens(t *testing.T) {
	s := newAgentScene(t)
	// Proxmox: the role's ttl (30m) is shorter than the window; the value is the whole header value.
	tok := s.open(s.redeem(s.redemption("pve", 3600)))
	end := s.w.clock.Load() + 1800
	if len(s.svc.pve) != 1 || s.svc.pveLog != 1 {
		t.Fatal(s.svc.pve, s.svc.pveLog)
	}
	id := s.svc.pve[0]
	if string(tok.Value) != "PVEAPIToken=agent-bot@pve!"+id+"="+pveSecret || tok.Expires != uint64(end) ||
		!strings.HasPrefix(id, "sb-") || !strings.HasSuffix(id, "-"+itoa(end)) {
		t.Fatalf("proxmox: %q %d", id, tok.Expires)
	}
	a := s.lastAudit()
	if a["token_ref"] != "agent-bot@pve!"+id || a["expires"] != time.Unix(end, 0).UTC().Format(time.RFC3339) ||
		a["rotated"] != nil {
		t.Fatalf("audit %v", a)
	}
	// Cloudflare: the default ttl (15m) is longer than the window (300 s).
	tok = s.open(s.redeem(s.redemption("cf", 300)))
	end = s.w.clock.Load() + 300
	if string(tok.Value) != cfValue || tok.Expires != uint64(end) || len(s.svc.cf) != 1 {
		t.Fatalf("cloudflare: %d", tok.Expires)
	}
	name := s.svc.cf["00000000000000000000000000000001"]
	if a := s.lastAudit(); a["token_ref"] != name+"/00000000000000000000000000000001" ||
		!strings.HasSuffix(name, "-"+itoa(end)) {
		t.Fatalf("audit %v", a)
	}
	// Home Assistant: the access token lives 1800 s, shorter than ttl and window (1h).
	tok = s.open(s.redeem(s.redemption("ha", 3600)))
	if string(tok.Value) != haToken || tok.Expires != uint64(s.w.clock.Load()+1800) {
		t.Fatalf("ha: %d", tok.Expires)
	}
	if a := s.lastAudit(); a["token_ref"] != "client/https://agent.example.org/" || a["rotated"] != nil {
		t.Fatalf("audit %v", a)
	}
	// A rotated refresh token is dropped and marked in the audit line; the token is still issued.
	s.svc.haRot = true
	tok = s.open(s.redeem(s.redemption("ha", 3600)))
	if string(tok.Value) != haToken {
		t.Fatal("ha rotated")
	}
	if a := s.lastAudit(); a["rotated"] != true || a["outcome"] != "issued" {
		t.Fatalf("audit %v", a)
	}
	noAgentSecret(t, s.audit.String()+s.log.String())
	// The next issuance sends the configured refresh token again.
	s.svc.haRot = false
	s.open(s.redeem(s.redemption("ha", 3600)))
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// TestReapProxmoxCloudflare: the reaper of BR-43 for Proxmox VE (at the first run, then only after the end of the
// latest token minted, so that PVE logs no login every 30 s) and Cloudflare (every run).
func TestReapProxmoxCloudflare(t *testing.T) {
	s := newAgentScene(t)
	ctx := context.Background()
	s.svc.pve = []string{"ci", "sb-0123456789abcdef-1"} // a foreign token and one of a crashed broker
	s.svc.cf["ffffffffffffffffffffffffffffffff"] = "laptop"
	out, err := s.b.ReapTokens(ctx)
	ok(t, err)
	if out["pve"] != 1 || s.svc.pveLog != 1 || len(s.svc.pve) != 1 || s.svc.pve[0] != "ci" || out["cf"] != 0 {
		t.Fatal(out, s.svc.pve, s.svc.pveLog)
	}
	// Nothing minted since: no login.
	out, err = s.b.ReapTokens(ctx)
	ok(t, err)
	if _, ran := out["pve"]; ran || s.svc.pveLog != 1 {
		t.Fatal(out, s.svc.pveLog)
	}
	// A token of 120 s and one of the Cloudflare role.
	s.open(s.redeem(s.redemption("pve", 120)))
	s.open(s.redeem(s.redemption("cf", 120)))
	if s.svc.pveLog != 2 || len(s.svc.pve) != 2 || len(s.svc.cf) != 2 {
		t.Fatal(s.svc.pveLog, s.svc.pve, s.svc.cf)
	}
	// Up to its end (rounded up by a second) the Proxmox role is not due.
	for _, d := range []int64{0, 121} {
		s.w.clock.Add(d)
		out, err = s.b.ReapTokens(ctx)
		ok(t, err)
		if _, ran := out["pve"]; ran || s.svc.pveLog != 2 {
			t.Fatal(d, out, s.svc.pveLog)
		}
	}
	if out["cf"] != 1 || len(s.svc.cf) != 1 {
		t.Fatal(out, s.svc.cf)
	}
	// A failed run stays due.
	s.w.clock.Add(1)
	s.svc.fail = http.StatusServiceUnavailable
	if _, err := s.b.ReapTokens(ctx); !errors.Is(err, tokens.ErrUpstream) {
		t.Fatal(err)
	}
	s.svc.fail = 0
	out, err = s.b.ReapTokens(ctx)
	ok(t, err)
	if out["pve"] != 1 || len(s.svc.pve) != 1 || s.svc.pveLog != 3 {
		t.Fatal(out, s.svc.pve, s.svc.pveLog)
	}
	out, err = s.b.ReapTokens(ctx)
	ok(t, err)
	if _, ran := out["pve"]; ran {
		t.Fatal(out)
	}
	// Only Proxmox roles enter the schedule.
	s.open(s.redeem(s.redemption("forgejo-ci", 120)))
	if _, ok := s.b.proxmoxReaps.until["forgejo-ci"]; ok || s.b.proxmoxReaps.done["forgejo-ci"] ||
		s.b.proxmoxReaps.done["cf"] {
		t.Fatal("schedule of another kind")
	}
	// A Cloudflare role whose parent token is gone fails.
	s.w.del("cf-parent")
	if _, err := s.b.ReapTokens(ctx); err == nil || !strings.Contains(err.Error(), "agent role cf") {
		t.Fatal(err)
	}
	// A Proxmox role whose password is gone fails at the first run of a new broker.
	s.w.del("pve-bot")
	b2 := s.w.broker(&fakeDB{}, &fetcher{})
	b2.HTTPClient = s.b.HTTPClient
	ok(t, b2.RefreshPolicy(ctx))
	if _, err := b2.ReapTokens(ctx); err == nil || !strings.Contains(err.Error(), "agent role pve") {
		t.Fatal(err)
	}
}

// TestReapSchedule: the decisions of the Proxmox reap schedule.
func TestReapSchedule(t *testing.T) {
	var s reapSchedule
	t1 := time.Unix(1000, 0)
	if !s.due("a", t1) {
		t.Fatal("first run")
	}
	s.reaped("a", t1)
	if s.due("a", t1.Add(time.Hour)) {
		t.Fatal("nothing minted")
	}
	s.minted("a", t1.Add(10*time.Second))
	s.minted("a", t1.Add(5*time.Second)) // an earlier end keeps the later one
	if s.due("a", t1.Add(10*time.Second)) {
		t.Fatal("at the end")
	}
	if !s.due("a", t1.Add(11*time.Second)) || !s.due("b", t1) {
		t.Fatal("after the end")
	}
	// A run that started before the end keeps the role due later.
	s.reaped("a", t1.Add(10*time.Second))
	if !s.due("a", t1.Add(11*time.Second)) {
		t.Fatal("kept")
	}
	s.reaped("a", t1.Add(11*time.Second))
	if s.due("a", t1.Add(time.Hour)) {
		t.Fatal("done")
	}
	// Another role's run keeps the first one's.
	s.reaped("b", t1)
	if s.due("a", t1.Add(time.Hour)) {
		t.Fatal("forgotten")
	}
}
