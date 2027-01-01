package e2e_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
	"github.com/WayneNani/symbolon/server/internal/translog"
)

// world is the real stack: a TLS server with the production handler chain (request proofs, privileges,
// validation) over a fresh migrated database, and a Connect client that trusts the server's certificate.
type world struct {
	t   *testing.T
	ctx context.Context
	db  testdb.DB
	cl  *client.Client
	url string
	srv *httptest.Server
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return newWorldWith(t, func(st *store.Store, url string) *translog.Log {
		return translog.New(translog.Config{Store: st, Origin: treeOrigin(t, url)})
	})
}

// newWorldWith is newWorld with a transparency log of its own.
func newWorldWith(t *testing.T, tl func(st *store.Store, url string) *translog.Log) *world {
	t.Helper()
	db := testdb.New(t)
	ctx := context.Background()
	st, err := store.Open(ctx, db.AppURL, false)
	ok(t, err)
	t.Cleanup(st.Close)
	wa, err := auth.NewWebAuthn(auth.DefaultRPID, []string{auth.DefaultOrigin}, nil)
	ok(t, err)
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	// The origin signed into every sign-in is the server's own URL, as SYMBOLON_ORIGIN is in production.
	srv.Config.Handler = auth.Middleware(st, time.Now, api.NewHandler(api.Config{Store: st, WebAuthn: wa, Origin: srv.URL, ShareLinks: true, RequestLinks: true,
		MailConfirm: true, Log: tl(st, srv.URL), IdP: e2eIssuers()}))
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cl, err := client.New(client.Config{Server: srv.URL, RootCAs: pool})
	ok(t, err)
	return &world{t: t, ctx: ctx, db: db, cl: cl, url: srv.URL, srv: srv}
}

// invite issues a single-use invite as symbolon-admin does.
func (w *world) invite() string {
	w.t.Helper()
	token, _ := auth.NewToken()
	_, err := w.db.Admin.Exec(w.ctx, "insert into app.invites (token_hash, expires_at) values ($1, now() + interval '1 hour')",
		auth.InviteHash(token))
	ok(w.t, err)
	return token
}

var kek = bytes.Repeat([]byte{0x42}, 32)

func opts(name string) account.Options {
	return account.Options{Platform: kek, Storage: logs.StorageHardware, Name: name,
		Now: func() uint64 { return uint64(time.Now().Unix()) }, Generation: testGeneration}
}

// dev is one device: its account state, its session and its sync engine.
type dev struct {
	w     *world
	d     *account.Device
	s     *client.Session
	e     *sync.Engine
	vault logs.ID
}

func (w *world) device(d *account.Device, s *client.Session, joined, status string) *dev {
	w.t.Helper()
	pv, _ := d.Log().PersonalVault()
	e, err := sync.Open(sync.Config{Transport: s, Ahead: s, Store: sync.NewMemStore(), StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: d, Holder: d.Authority(), Server: w.url, Joined: joined, Status: status,
		Now: func() uint64 { return uint64(time.Now().Unix()) }})
	ok(w.t, err)
	return &dev{w: w, d: d, s: s, e: e, vault: pv}
}

// keys returns a device's authority keys from its device-local wrap (DV-1), as a client restoring the device
// does.
func keys(t *testing.T, d *account.Device) *crypto.AuthorityKeys {
	t.Helper()
	ad, err := cbor.Marshal(struct {
		Authority logs.ID `cbor:"authority"`
	}{d.Authority()})
	ok(t, err)
	dk, err := account.DeviceKEK(kek, d.Authority())
	ok(t, err)
	k, err := crypto.UnwrapAuthority(dk, "authority", ad, d.LocalKeys().AuthorityWrap)
	ok(t, err)
	return k
}

// write seals the next revision of an item in the personal vault and writes a head.
func (x *dev) write(item logs.ID, title string) {
	x.w.t.Helper()
	x.writeIn(x.vault, item, &items.Plain{Type: items.TypeLogin, Title: title, URLs: []string{"https://example.org"}})
}

// writeIn seals the next revision of an item in a vault and writes a head.
func (x *dev) writeIn(vault, item logs.ID, plain *items.Plain) {
	x.w.t.Helper()
	ok(x.w.t, x.put(vault, map[logs.ID]*items.Plain{item: plain}))
}

// put seals the next revisions of items in a vault and writes one head over them.
func (x *dev) put(vault logs.ID, plains map[logs.ID]*items.Plain) error {
	vs := x.e.VaultState(vault)
	pos, epoch := x.e.Position(vault)
	tk, err := x.e.Keys().TK(items.ID(vault), epoch)
	if err != nil {
		return err
	}
	var sealed []*items.Sealed
	for item, plain := range plains {
		s, err := items.Seal(vs.NextRevisionKey(items.ID(item)), tk, x.d.Identity(),
			items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()}, plain)
		if err != nil {
			return err
		}
		sealed = append(sealed, s)
	}
	step, err := x.e.NextHead(vault, x.d.Identity(), sealed)
	if err != nil {
		return err
	}
	_, err = x.e.WriteHead(x.w.ctx, vault, step, sealed)
	return err
}

// read syncs and returns the title of the accepted revision of an item.
func (x *dev) read(item logs.ID) string {
	x.w.t.Helper()
	_, err := x.e.Sync(x.w.ctx)
	ok(x.w.t, err)
	rev, err := x.e.Open(x.vault, item)
	ok(x.w.t, err)
	p, err := rev.Plain()
	ok(x.w.t, err)
	return p.Title
}

// recoveryAuthority derives the recovery authority a code belongs to (RC-K1), as account.Recover does.
func recoveryAuthority(t *testing.T, l *logs.AccountLog, code string) (logs.ID, *crypto.AuthorityKeys) {
	t.Helper()
	c, err := crypto.ParseCode(code)
	ok(t, err)
	for _, a := range l.Authorities() {
		if a.Kind != logs.AuthorityRecovery {
			continue
		}
		k, err := crypto.DeriveAuthorityKeysOf(a.Bundle.B.Generation(), c, a.ID[:])
		ok(t, err)
		if k.Kid() == a.Kid() {
			return a.ID, k
		}
	}
	t.Fatal("no recovery authority for the code")
	return logs.ID{}, nil
}

// TestEndToEnd: create an account, add recovery codes, write an item, pair a second device and read the item
// there, write back, cross-check gossip, recover with a code (read, head confirmation by the first device,
// removal of the code and rotation), revoke the recovery authority at the server.
func TestEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	yes := func(*account.PairingRequest) bool { return true }

	// Account creation (05 §1): the invite consumes the genesis; publishing the rest appends nothing twice.
	dA, out, err := account.Create(opts("laptop"))
	ok(t, err)
	sA, err := w.cl.CreateAccount(ctx, w.invite(), "alice", out.Account[0], keys(t, dA))
	ok(t, err)
	a := w.device(dA, sA, sync.JoinedGenesis, sync.StatusConfirmed)
	ok(t, a.e.Publish(ctx, out))
	n, err := a.e.LoadKeyring(ctx, dA)
	ok(t, err)
	if n != 1 {
		t.Fatalf("keyring: %d keys", n)
	}
	codes, rc, err := dA.AddRecoveryCodes()
	ok(t, err)
	ok(t, a.e.Publish(ctx, rc)) // registers the 8 recovery authorities with the server

	item := logs.NewID()
	a.write(item, "mail")

	// Pairing (05 §3).
	acct, err := w.cl.ResolveAccount(ctx, "alice")
	ok(t, err)
	if acct != dA.Log().Account() {
		t.Fatal("ResolveAccount returned another account")
	}
	nd, err := account.StartPairing(acct, opts("phone"))
	ok(t, err)
	anon := w.cl.Anonymous()
	if _, err := sync.StartPairing(ctx, anon, nd, acct); !errors.Is(err, sync.ErrNoPairingWindow) {
		t.Fatalf("pairing before the window: %v", err) // PR-11
	}
	ok(t, a.e.OpenPairingWindow(ctx)) // "Gerät hinzufügen" on the existing device
	poll, err := sync.StartPairing(ctx, anon, nd, acct)
	ok(t, err)
	if _, _, err := sync.FinishPairing(ctx, anon, nd, acct, poll); !errors.Is(err, sync.ErrNotReady) {
		t.Fatalf("FinishPairing before approval: %v", err)
	}
	// Before the approval the phone cannot sign in: its authority is not registered yet.
	if _, err := w.cl.SignIn(ctx, acct, nd.Authority(), nd.Signer()); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("sign-in before the approval: %v", err)
	}
	ok(t, a.e.ApprovePairing(ctx, dA, nd.Code(), yes)) // registers the phone's authority (PR-5)
	// OI-33: the phone takes the response anonymously, then signs in with its own authority and fetches the
	// account log through its own session (PR-3).
	resp, err := sync.TakePairing(ctx, anon, nd, poll)
	ok(t, err)
	if _, err := sync.TakePairing(ctx, anon, nd, poll); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("second take: %v", err) // the server deleted the session (PR-5)
	}
	sB, err := w.cl.SignIn(ctx, acct, nd.Authority(), nd.Signer())
	ok(t, err)
	dB, handover, err := sync.FinishPairingAs(ctx, sB, nd, acct, resp)
	ok(t, err)
	b := w.device(dB, sB, sync.JoinedPairing, sync.StatusConfirmed)
	_, err = b.e.LoadKeyring(ctx, dB)
	ok(t, err)
	ok(t, b.e.LoadIdentity(ctx, dB))
	_, err = b.e.MergeHandover(ctx, handover)
	ok(t, err)
	if got := b.read(item); got != "mail" {
		t.Fatalf("phone reads %q", got)
	}
	b.write(item, "mail (phone)")
	if got := a.read(item); got != "mail (phone)" {
		t.Fatalf("laptop reads %q", got)
	}

	// Gossip (07 §7): the phone's record reaches the laptop; nothing diverges.
	epoch := dA.Log().Epoch().Epoch
	sent, err := b.e.PublishGossip(ctx, dB.AK(), epoch)
	ok(t, err)
	if !sent {
		t.Fatal("no gossip sent")
	}
	ok(t, a.e.CheckGossip(ctx, dA.AK(), epoch))
	if _, found := gossipSeen(a.e.State(), dB.Authority()); !found {
		t.Fatal("laptop did not see the phone's gossip")
	}

	// Recovery with a code (05 §4) on a fresh client: public material, sign-in by the recovery authority that
	// certifies the new device's session key.
	mat, err := w.cl.Anonymous().FetchRecovery(ctx, "alice")
	ok(t, err)
	served := make([]*logs.Entry, 0, len(mat.Entries))
	for _, raw := range mat.Entries {
		en, err := logs.Decode(raw)
		ok(t, err)
		served = append(served, en)
	}
	envs := account.Envelopes{}
	for _, env := range mat.Envelopes {
		var kid crypto.Kid
		copy(kid[:], env.Recipient)
		envs[account.EnvelopeKey{Entry: served[*env.LogSeq].Hash(), Recipient: kid}] = env.Payload
	}
	if len(mat.Envelopes) != account.RecoverySetSize {
		t.Fatalf("recovery material holds %d envelopes", len(mat.Envelopes))
	}
	dR, ro, err := account.Recover(mat.Account, account.RecoveryParams{Served: served, Envelopes: envs, Code: codes[2]},
		opts("new laptop"))
	ok(t, err)
	rid, rkeys := recoveryAuthority(t, dR.Log(), codes[2])
	sR, err := w.cl.SignIn(ctx, acct, rid, rkeys)
	ok(t, err)
	r := w.device(dR, sR, sync.JoinedRecovery, sync.StatusUnconfirmed)
	ok(t, r.e.Publish(ctx, ro)) // add-authority of the new device, registered with the server
	_, err = r.e.LoadKeyring(ctx, dR)
	ok(t, err)
	if got := r.read(item); got != "mail (phone)" {
		t.Fatalf("recovered device reads %q", got)
	}

	// Head confirmation by the laptop (05 §3.1), then removal of the used code and rotation (§4 step 9).
	cs, err := dR.StartConfirmation()
	ok(t, err)
	cpoll, err := sync.StartConfirmation(ctx, sR, cs)
	ok(t, err)
	// The laptop syncs first: ApproveConfirmation checks Q against its own copy (CF-2) and does not fetch.
	_, err = a.e.SyncAccount(ctx)
	ok(t, err)
	ok(t, a.e.ApproveConfirmation(ctx, dA, cs.Code(), func(*account.ConfirmRequest) bool { return true }))
	_, err = r.e.FinishConfirmation(ctx, cs, cpoll)
	ok(t, err)
	co, err := dR.CompleteRecovery(r.e.VaultLog(r.vault))
	ok(t, err)
	ok(t, r.e.Publish(ctx, co))

	// The new device signs in as itself and revokes the recovery authority: its sessions end, it cannot sign in.
	sD, err := w.cl.SignIn(ctx, acct, dR.Authority(), keys(t, dR))
	ok(t, err)
	ok(t, sD.RevokeAuthority(ctx, rid))
	if _, err := sR.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("session of the revoked authority: %v", err)
	}
	if _, err := w.cl.SignIn(ctx, acct, rid, rkeys); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("sign-in of the revoked authority: %v", err)
	}
	notices, err := a.e.SyncAccount(ctx)
	ok(t, err)
	if !hasNotice(notices, logs.TypeRotate) {
		t.Fatalf("laptop notices %v, want the rotation", notices)
	}
	ok(t, sD.SignOut(ctx))
}

func gossipSeen(st *sync.ClientState, authority logs.ID) (sync.GossipSeen, bool) {
	for _, g := range st.Gossip {
		if g.Authority == authority {
			return g, true
		}
	}
	return sync.GossipSeen{}, false
}

func hasNotice(ns []sync.Notice, typ string) bool {
	for _, n := range ns {
		if n.Type == typ {
			return true
		}
	}
	return false
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
