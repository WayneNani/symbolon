package sync_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestHeadsOf (05 RV-9): bob wrote before and after the head that opened his obligation; the admin sees every one of his
// waiting heads before the removal, and nobody else's. Nothing is changed by looking.
func TestHeadsOf(t *testing.T) {
	w, a, b, v := staleAfterSelfDemotion(t)
	look := func(who ...logs.ID) []sync.WaitingHead {
		t.Helper()
		hs, err := a.e.HeadsOf(w.ctx, v.id, who)
		ok(t, err)
		return hs
	}
	for _, x := range []*dev{a, b} { // bob gave up write himself: a removal accepts nothing (HD-3)
		if got := look(acct(x)); len(got) != 0 {
			t.Fatalf("got %+v", got)
		}
	}
	v.appendTo(t, a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleWrite})
	writes := w.srv.Writes()
	if got := look(acct(b)); !slices.Equal(got, []sync.WaitingHead{{Account: acct(b), Seq: 0}}) {
		t.Fatalf("got %+v", got)
	}
	if got := look(acct(a)); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
	if w.srv.Writes() != writes {
		t.Fatal("something was written")
	}
	if _, has := a.e.VaultState(v.id).Head(); has {
		t.Fatal("a head was accepted")
	}
	b.spoils(t, v.id, []byte{1}, logs.Hash{7})
	if hs, err := a.e.HeadsOf(w.ctx, v.id, []logs.ID{acct(b)}); err == nil || hs != nil {
		t.Fatalf("no record: %v %v", hs, err)
	}
	a.withFaults(failOn("GetHeads"))
	_, err := a.e.HeadsOf(w.ctx, v.id, nil)
	want(t, err, errBoom)
	a.withFaults(failOn("GetLog"))
	_, err = a.e.HeadsOf(w.ctx, v.id, nil)
	want(t, err, errBoom)
}

// TestHeadsOfInvalid: a chain that decodes but does not verify is its error, not a short list.
func TestHeadsOfInvalid(t *testing.T) {
	a, b, c, v := barrierWorld(t)
	a.writeIn(v, logs.NewID(), login("second"))
	a.demotes(t, b, v, logs.BindHead(logs.HeadRef{Seq: 0, Hash: logs.Hash{9}}))
	if hs, err := a.e.HeadsOf(a.w.ctx, v, []logs.ID{acct(b)}); err != nil || len(hs) != 0 {
		t.Fatalf("nothing new to verify: %v %v", hs, err)
	}
	hs, err := c.e.HeadsOf(a.w.ctx, v, []logs.ID{acct(b)})
	if !errors.Is(err, sync.ErrFork) || hs != nil {
		t.Fatalf("got %v %v", hs, err)
	}
}

// TestContradicted (04 HD-11): the entry, its signer, both heads and the items in doubt, from what the server proves.
func TestContradicted(t *testing.T) {
	a, b, c, v := barrierWorld(t)
	before := a.lastHead(v)
	doubt := logs.NewID()
	b.writeIn(v, doubt, login("inserted"))
	fl, r := &faulty{Transport: c.tr}, &rewriter{}
	c.tr = fl
	c.withRewriter(r)
	c.mustRead(t, v, 2)
	a.demotes(t, b, v, before)
	_, err := c.e.SyncVault(c.w.ctx, v)
	want(t, err, sync.ErrFork)
	explain := func(err error) sync.Contradiction {
		t.Helper()
		got, ok := c.e.Contradicted(c.w.ctx, v, err)
		if !ok {
			t.Fatalf("%v is not explained", err)
		}
		if got.Vault != v || got.Entry != lastEntry(a, v).Seq || !slices.Equal(got.By, []logs.ID{acct(a)}) ||
			got.Named != before || got.Own != b.lastHead(v) || got.Short {
			t.Fatalf("got %+v", got)
		}
		return got
	}
	if got := explain(err); !got.Known || !slices.Equal(got.Items, []logs.ID{doubt}) {
		t.Fatalf("got %+v", got)
	}
	// A server that then serves no head at all is an error of its own; the contradiction is found all the same.
	if got := explain(sync.ErrRollback); !got.Known {
		t.Fatalf("got %+v", got)
	}
	// Without a proof nothing is claimed.
	fl.hook = failOn("GetHeads")
	if got := explain(err); got.Known || got.Items != nil {
		t.Fatalf("got %+v", got)
	}
	fl.hook = nil
	r.heads = func([][]byte) [][]byte { return [][]byte{{1}} }
	if got := explain(err); got.Known || got.Items != nil {
		t.Fatalf("got %+v", got)
	}
	far := &items.BarrierError{Barrier: items.Barrier{Seq: 99}, Own: true, Err: items.ErrFork}
	if got, some := c.e.Contradicted(c.w.ctx, v, far); some { // names an entry that this engine does not hold
		t.Fatalf("got %+v", got)
	}
	c.reopen() // holds no log yet
	if got, some := c.e.Contradicted(c.w.ctx, v, err); some {
		t.Fatalf("got %+v", got)
	}
}

// TestContradictedNoAccess (13 PO-4, 15 TG-5): a contradiction gives nobody back what the logs do not allow any more,
// whichever error the sync ended with.
func TestContradictedNoAccess(t *testing.T) {
	stop := func(t *testing.T, temporary bool) (a, c *dev, v logs.ID, err error) {
		t.Helper()
		a, b, c, v := barrierWorld(t)
		if temporary {
			_, err := a.e.Revoke(a.w.ctx, a.d, v, []logs.ID{acct(c)})
			ok(t, err)
			ok(t, a.e.Grant(a.w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead, Until: a.w.clock + 100}}))
		}
		b.mustRead(t, v, 1)
		before := a.lastHead(v)
		b.writeIn(v, logs.NewID(), login("inserted"))
		c.mustRead(t, v, 2)
		a.demotes(t, b, v, before)
		_, err = c.e.SyncVault(c.w.ctx, v)
		want(t, err, sync.ErrFork)
		if _, some := c.e.Contradicted(c.w.ctx, v, err); !some {
			t.Fatal("setup: not explained")
		}
		return a, c, v, err
	}
	refused := func(t *testing.T, c *dev, v logs.ID, errs ...error) {
		t.Helper()
		for _, err := range errs {
			if got, some := c.e.Contradicted(c.w.ctx, v, err); some {
				t.Fatalf("%v: got %+v", err, got)
			}
		}
	}
	t.Run("expired", func(t *testing.T) {
		_, c, v, err := stop(t, true)
		c.w.clock += 100
		_, now := c.e.SyncVault(c.w.ctx, v)
		want(t, now, sync.ErrGrantExpired)
		refused(t, c, v, err, now, errBoom)
	})
	t.Run("removed", func(t *testing.T) {
		a, c, v, err := stop(t, false)
		a.forges(t, v, vaultEntry(t, v, lastEntry(a, v), a, logs.TypeRevoke,
			logs.RevokeBody{Principal: acct(c), Head: a.lastHead(v)}))
		ok(t, c.e.SyncVaultLog(c.w.ctx, v))
		refused(t, c, v, err, errBoom)
	})
	t.Run("policy", func(t *testing.T) { // 24 IP-17: the org asks for a login that carol does not have
		f := newFam(t)
		w, a, org := f.w, f.a, f.org.Org
		b, c := f.join(t, "bob"), f.join(t, "carol")
		v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
		ok(t, err)
		a.grant(t, v, logs.RoleWrite, b)
		a.grant(t, v, logs.RoleRead, c)
		b.mustRead(t, v, 0)
		b.writeIn(v, logs.NewID(), login("first"))
		a.mustRead(t, v, 1)
		before := a.lastHead(v)
		b.writeIn(v, logs.NewID(), login("inserted"))
		c.mustRead(t, v, 2)
		a.demotes(t, b, v, before)
		_, err = c.e.SyncVault(w.ctx, v)
		want(t, err, sync.ErrFork)
		if _, some := c.e.Contradicted(w.ctx, v, err); !some {
			t.Fatal("setup: not explained")
		}
		p := logs.DefaultPolicy()
		p.IdP = &logs.IdPPolicy{Issuer: "https://idp.example.org/realms/team", ClientID: "symbolon", MaxAge: 3600}
		ok(t, qerr(a.e.SetPolicy(w.ctx, a.d, org, p)))
		_, now := c.e.SyncVault(w.ctx, v)
		want(t, now, sync.ErrIdPLogin)
		refused(t, c, v, err, now, errBoom)
	})
}

// TestContradictedEmpty: an entry that names the empty chain puts every accepted item in doubt.
func TestContradictedEmpty(t *testing.T) {
	a, b, c, v := barrierWorld(t)
	c.mustRead(t, v, 1)
	a.demotes(t, b, v, logs.NoHead())
	_, err := c.e.SyncVault(c.w.ctx, v)
	want(t, err, sync.ErrFork)
	got, some := c.e.Contradicted(c.w.ctx, v, err)
	if !some || !got.Known || len(got.Items) != 1 || got.Named != logs.NoHead() {
		t.Fatalf("got %+v %v", got, some)
	}
}

// TestContradictedServed: a served head contradicts, or the named one is withheld. What was accepted is not in doubt.
func TestContradictedServed(t *testing.T) {
	t.Run("served", func(t *testing.T) {
		a, b, c, v := barrierWorld(t)
		fl := &faulty{Transport: c.tr}
		c.tr = fl
		c.reopen()
		a.demotes(t, b, v, a.lastHead(v))
		_, err := b.tryWrite(v, logs.NewID(), login("inserted"))
		want(t, err, sync.ErrFork)
		_, err = c.e.SyncVault(c.w.ctx, v)
		got, some := c.e.Contradicted(c.w.ctx, v, err)
		if !some || !got.Known || got.Short || got.Items != nil || got.Own != a.lastHead(v) {
			t.Fatalf("got %+v %v", got, some)
		}
		fl.hook = failOn("GetHeads") // no proof is needed for that
		if got, _ := c.e.Contradicted(c.w.ctx, v, err); !got.Known {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("short", func(t *testing.T) {
		f, ms, v, _ := forkBase(t, logs.RoleWrite, logs.RoleRead)
		a, b, c, d := f.a, ms[0], ms[1], ms[2]
		a.writeIn(v, logs.NewID(), login("second"))
		a.demotes(t, b, v, a.lastHead(v))
		c.cutting(1)
		_, err := c.e.SyncVault(c.w.ctx, v)
		got, some := c.e.Contradicted(c.w.ctx, v, err)
		if !some || !got.Known || !got.Short || got.Items != nil {
			t.Fatalf("got %+v %v", got, some)
		}
		// With another error the accepted head is only behind the log, which contradicts nothing.
		if got, some := c.e.Contradicted(c.w.ctx, v, errBoom); some {
			t.Fatalf("got %+v", got)
		}
		a.grant(t, v, logs.RoleRead, d)
		d.accepts(a)
		d.cutting(0)
		_, err = d.read(v)
		if got, some := d.e.Contradicted(d.w.ctx, v, err); !some || got.Own != logs.NoHead() || !got.Short || !got.Known {
			t.Fatalf("got %+v %v", got, some)
		}
		d.cutting(1) // new heads, but not up to the named one
		_, err = d.read(v)
		if got, some := d.e.Contradicted(d.w.ctx, v, err); !some || !got.Short || !got.Known {
			t.Fatalf("got %+v %v", got, some)
		}
	})
	t.Run("none", func(t *testing.T) {
		a, _, _, v := barrierWorld(t)
		if got, some := a.e.Contradicted(a.w.ctx, v, sync.ErrRollback); some {
			t.Fatalf("got %+v", got)
		}
		// Merely behind the log: the heads were not fetched.
		_, _, c, v := barrierWorld(t)
		if got, some := c.e.Contradicted(c.w.ctx, v, errBoom); some {
			t.Fatalf("got %+v", got)
		}
	})
}

// blobSource serves the same contents whatever is asked for.
type blobSource struct {
	blobs []sync.BlobData
	err   error
	asked int
}

func (b *blobSource) GetBlobs(context.Context, logs.ID, []sync.BlobRef) ([]sync.BlobData, error) {
	b.asked++
	return b.blobs, b.err
}

// TestFetchAccepted (07 CS-18): the engine takes back contents that it lacks, but only for revisions that it accepted, and
// asks for nothing that it holds.
func TestFetchAccepted(t *testing.T) {
	_, _, c, v := barrierWorld(t)
	tr := c.e.VaultState(v).Triples()[0]
	raw, err := c.tr.GetBlobs(c.w.ctx, v, []sync.BlobRef{{Item: logs.ID(tr.Item), Rev: tr.Rev, Hash: logs.Hash(tr.Blob)}})
	ok(t, err)
	fl := c.withFaults(failOn("GetBlobs"))
	ok(t, c.e.SyncVaultLog(c.w.ctx, v))
	if _, err := c.read(v); err == nil {
		t.Fatal("setup: the blobs were served")
	}
	open := func() error { _, err := c.e.Open(v, logs.ID(tr.Item)); return err }
	foreign, good := &blobSource{blobs: []sync.BlobData{{Bytes: []byte{1, 2, 3}}}}, &blobSource{blobs: raw}
	if n := c.e.FetchAccepted(c.w.ctx, v, &blobSource{err: errBoom}, foreign); n != 1 || open() == nil {
		t.Fatalf("%d missing, open %v", n, open())
	}
	if n := c.e.FetchAccepted(c.w.ctx, v, foreign, good); n != 0 {
		t.Fatalf("%d missing", n)
	}
	ok(t, open())
	if n := c.e.FetchAccepted(c.w.ctx, v, good); n != 0 || good.asked != 1 {
		t.Fatalf("%d missing, asked %d times", n, good.asked)
	}
	fl.hook = nil
	c.reopen()
	ok(t, c.e.SyncVaultLog(c.w.ctx, v))
	if n := c.e.FetchAccepted(c.w.ctx, v); n != 0 { // the server itself
		t.Fatalf("%d missing", n)
	}
}

// TestSentError: a sync that fails after the server took the head says so: the caller must not write it again.
func TestSentError(t *testing.T) {
	a, _, _, v := barrierWorld(t)
	fl := a.withFaults(nil)
	a.mustRead(t, v, 1)
	fl.hook = func(op string, _ logs.ID) error {
		if op == "PutHead" {
			fl.hook = failOn("GetHeads")
		}
		return nil
	}
	_, err := a.tryWrite(v, logs.NewID(), login("sent"))
	want(t, err, errBoom)
	var se *sync.SentError
	if !errors.As(err, &se) || !strings.Contains(err.Error(), errBoom.Error()) {
		t.Fatalf("got %v", err)
	}
	fl.hook = failOn("PutHead")
	if _, err := a.tryWrite(v, logs.NewID(), login("not sent")); errors.As(err, &se) || !errors.Is(err, errBoom) {
		t.Fatalf("got %v", err)
	}
}
