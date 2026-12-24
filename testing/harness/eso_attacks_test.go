package harness_test

// Kubernetes provider symbolon-eso (spec/21-kubernetes.md KE-10, KE-11; attack matrix row "Kubernetes provider
// behind a malicious server").

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/eso"
	"github.com/WayneNani/symbolon/internal/machinehost"
	"github.com/WayneNani/symbolon/testing/harness"
)

// TestRule_KE_MaliciousServer: symbolon-eso hands ESO a value only from a vault its machine validated. The server
// rolls the vault back or forges a blob → 502 without a value (never 404, which would make ESO delete the Secret,
// and never the cached value); while the server is unreachable the cache answers within its TTL and 503 follows
// after it. The machine writes nothing.
func TestRule_KE_MaliciousServer(t *testing.T) {
	n := newNet(t)
	owner := n.create("owner")
	vault := secretsVault(t, owner)
	item := logs.NewID()
	writeSecret(t, owner, vault, item, "PAYMENT_API_KEY", "v1")
	m := enrolMachine(t, n, owner, vault)
	calls := len(n.srv.Calls())
	tr := n.srv.Client("machine", m.Identity().ID())
	token := strings.Repeat("k", 48)
	cfg, err := eso.ParseConfig([]byte(`{"clients":[{"name":"eso","token_sha256":"` + eso.TokenHash(token) +
		`","allow":["symbolon://prod/*"]}]}`))
	noErr(t, err)
	now := func() time.Time { return time.Unix(int64(n.clock), 0) }
	h := &eso.Handler{Config: cfg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Ready: func() bool { return true }, Now: now,
		Source: machinehost.NewMachineSource(m, func(context.Context) (sync.Transport, error) { return tr, nil }, 0, now)}
	ask := func() (int, string) {
		req := httptest.NewRequest("GET", eso.Path+"?ref=symbolon://prod/PAYMENT_API_KEY", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var body struct {
			Value string `json:"value"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body.Value
	}
	if code, v := ask(); code != 200 || v != "v1" {
		t.Fatalf("live: %d %q", code, v)
	}
	writeSecret(t, owner, vault, item, "PAYMENT_API_KEY", "v2")
	if code, v := ask(); code != 200 || v != "v2" {
		t.Fatalf("rotated: %d %q", code, v)
	}

	// MS-4: the server serves the vault as it was before the rotation.
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"machine"}}, n.back, 3))
	if code, v := ask(); code != 502 || v != "" {
		t.Fatalf("rollback: %d %q", code, v)
	}
	n.srv.Reset()

	// A forged blob of a new revision.
	writeSecret(t, owner, vault, item, "PAYMENT_API_KEY", "v3")
	n.srv.Add(harness.Mutation{Name: "forge", Sel: harness.Sel{Clients: []string{"machine"}, Op: harness.OpGetBlobs},
		Edit: func(_ harness.Call, p *harness.Payload) {
			for i := range p.Blobs {
				b := append([]byte(nil), p.Blobs[i].Bytes...)
				b[len(b)/2] ^= 1
				p.Blobs[i].Bytes = b
			}
		}})
	if code, v := ask(); code != 502 || v != "" {
		t.Fatalf("forged blob: %d %q", code, v)
	}
	n.srv.Reset()
	if code, v := ask(); code != 200 || v != "v3" {
		t.Fatalf("honest again: %d %q", code, v)
	}

	// Outage: the cache within the TTL, then fail closed with 503 (ESO keeps the Secret).
	n.srv.Add(harness.Mutation{Name: "outage", Sel: harness.Sel{Clients: []string{"machine"}},
		Route: func(harness.Call, logs.ID) sync.Transport { return unreachable{} }})
	n.clock += machine.DefaultTTL - 1
	if code, v := ask(); code != 200 || v != "v3" {
		t.Fatalf("outage within the TTL: %d %q", code, v)
	}
	n.clock++
	if code, v := ask(); code != 503 || v != "" {
		t.Fatalf("outage after the TTL: %d %q", code, v)
	}
	n.srv.Reset()

	if w := n.writesBy("machine", calls); len(w) != 0 {
		t.Fatalf("machine wrote to the server: %v", w)
	}
}
