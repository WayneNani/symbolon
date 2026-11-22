package machine_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Guard tests: a check that rejects input before any network traffic or processing must be observable on its own
// (mutation testing, gomutant categories "Umgehbare Prüfungen" and "Ungetestete Fehlerbehandlung").

// counting is a transport that counts log and blob requests.
type counting struct {
	sync.Transport
	logs, vaultLogs, blobs int
}

func (c *counting) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	c.logs++
	if id.Kind == logs.KindVault {
		c.vaultLogs++
	}
	return c.Transport.GetLog(ctx, id, from)
}

func (c *counting) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	c.blobs++
	return c.Transport.GetBlobs(ctx, v, refs)
}

// TestInitChecksTrustBeforeDialing: a malformed trust anchor fails before the server is contacted.
func TestInitChecksTrustBeforeDialing(t *testing.T) {
	w := newWorld(t)
	p := w.params(newStore())
	dialed := false
	dial := p.Dial
	p.Dial = func(id *machine.Identity) (sync.Transport, error) { dialed = true; return dial(id) }
	p.Trust = "nope"
	_, err := machine.Init(w.ctx, p)
	want(t, err, machine.ErrFingerprint)
	if dialed {
		t.Fatal("dialed with a malformed trust anchor")
	}
}

// TestInitEmptyAccountLog: a server that answers with an empty account log is not trusted, even for a trust
// anchor that matches the zero genesis kid of an empty log.
func TestInitEmptyAccountLog(t *testing.T) {
	w := newWorld(t)
	p := w.params(newStore())
	p.Trust = crypto.Fingerprint(crypto.Kid{})
	p.Dial = func(*machine.Identity) (sync.Transport, error) {
		return hook{getLog: func(logs.LogID, uint64) ([][]byte, error) { return [][]byte{}, nil }}, nil
	}
	_, err := machine.Init(w.ctx, p)
	want(t, err, machine.ErrTrust)
}

// TestAcceptFromChecksNameFirst: an invalid grant name fails before anything is fetched.
func TestAcceptFromChecksNameFirst(t *testing.T) {
	w := newWorld(t)
	m := w.initMachine(newStore())
	tr := &counting{Transport: w.session(m)}
	_, err := m.AcceptFrom(w.ctx, tr, "bad name", w.vault, nil)
	want(t, err, machine.ErrInvalid)
	if tr.logs != 0 {
		t.Fatalf("%d log requests for an invalid name", tr.logs)
	}
}

// TestFetchChecksEnvelopeBeforeBlobs: a grant envelope that does not open stops the fetch before any blob is
// requested.
func TestFetchChecksEnvelopeBeforeBlobs(t *testing.T) {
	w := newWorld(t)
	w.write(logs.NewID(), apiKey("KEY", "v1"))
	m := w.initMachine(newStore())
	w.approve(m, "prod")
	tr := &counting{Transport: w.session(m)}
	if _, err := m.Secrets(w.ctx, tr, "prod"); err != nil || tr.blobs == 0 {
		t.Fatalf("control: %v, %d blob requests", err, tr.blobs)
	}
	m2 := w.initMachine(newStore())
	g2 := w.approve(m2, "prod")
	g2.Envelope = bytes.Clone(g2.Envelope)
	g2.Envelope[len(g2.Envelope)-1] ^= 1
	ok(t, m2.Accept(g2))
	tr = &counting{Transport: w.session(m2)}
	_, err := m2.Secrets(w.ctx, tr, "prod")
	want(t, err, logs.ErrEnvelope)
	if tr.blobs != 0 {
		t.Fatalf("%d blob requests after a failed envelope", tr.blobs)
	}
}

// TestWithheldHeadsAfterFetch: after a fetch saw a head, a server that withholds every head of the vault (and an
// engine whose state was lost) is a rollback (MS-4).
func TestWithheldHeadsAfterFetch(t *testing.T) {
	w := newWorld(t)
	st := newStore()
	m := w.initMachine(st)
	w.approve(m, "prod")
	before := w.srv.Writes()
	w.write(logs.NewID(), apiKey("A", "1"))
	_, err := m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	st.forgot[sync.StateFile] = true
	_, err = m.Secrets(w.ctx, w.srv.Session(m.Identity().ID()).AsOf(before), "prod")
	want(t, err, sync.ErrRollback)
}

// TestApproveTKCount: the TK list must hold exactly one key per epoch, neither fewer nor more.
func TestApproveTKCount(t *testing.T) {
	w := newWorld(t)
	m := w.initMachine(newStore())
	req, err := m.Request("web-01")
	ok(t, err)
	ok(t, w.e.SyncVaultLog(w.ctx, w.vault))
	vl := w.e.VaultLog(w.vault)
	tk, err := w.e.Keys().TK(items.ID(w.vault), 0)
	ok(t, err)
	l := w.admin.Log()
	for _, tks := range [][]crypto.Secret{{}, {tk, tk}} {
		_, _, err := machine.Approve(machine.ApproveParams{Vault: vl, Name: "prod", Identity: w.admin.Identity(),
			Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req, Typed: m.Identity().Fingerprint(),
			TKs: tks, Now: w.clock})
		want(t, err, machine.ErrInvalid)
	}
}

// TestEngineRollbackNotMasked: a rollback that the engine detects while syncing the vault is returned, not masked
// by the head the engine accepted earlier.
func TestEngineRollbackNotMasked(t *testing.T) {
	w := newWorld(t)
	m := w.initMachine(newStore())
	w.approve(m, "prod")
	w.write(logs.NewID(), apiKey("A", "1"))
	_, err := m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	before := w.srv.Writes()
	w.write(logs.NewID(), apiKey("B", "2"))
	_, err = m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	_, err = m.Secrets(w.ctx, w.srv.Session(m.Identity().ID()).AsOf(before), "prod")
	want(t, err, sync.ErrRollback)
}
