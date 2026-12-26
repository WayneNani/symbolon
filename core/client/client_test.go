package client_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

var ctx = context.Background()

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func is(t *testing.T, what string, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s: got %v, want %v", what, err, target)
	}
}

// acct is an account on the fake: its genesis, device keys and a session.
type acct struct {
	id      logs.ID
	device  logs.ID
	keys    *crypto.AuthorityKeys
	genesis *logs.Entry
	s       *client.Session
}

func genesis(t *testing.T, account, device logs.ID, keys *crypto.AuthorityKeys) *logs.Entry {
	t.Helper()
	identity := crypto.GenerateAuthorityKeys()
	e, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: account}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: account, Identity: logs.KeyOf(identity.Bundle()), PersonalVault: logs.NewID(),
			MinVersion: logs.Version, Authority: logs.AuthorityRecord{ID: device, Kind: logs.AuthorityDevice,
				Bundle: logs.KeyOf(keys.Bundle()), Name: []byte("n"), Storage: logs.StorageHardware}}})
	ok(t, err)
	return e.Sign(identity, keys)
}

// create creates an account with handle on the fake.
func create(t *testing.T, f *fake, c *client.Client, handle string) *acct {
	t.Helper()
	a := &acct{id: logs.NewID(), device: logs.NewID(), keys: crypto.GenerateAuthorityKeys()}
	a.genesis = genesis(t, a.id, a.device, a.keys)
	s, err := c.CreateAccount(ctx, f.invite(), handle, a.genesis, a.keys)
	ok(t, err)
	a.s = s
	return a
}

// next returns the next account-log entry after prev.
func next(t *testing.T, prev *logs.Entry, typ string, body any, keys *crypto.AuthorityKeys) *logs.Entry {
	t.Helper()
	h := prev.Hash()
	e, err := logs.NewEntry(logs.Draft{Log: prev.Log, Seq: prev.Seq + 1, Prev: &h, Type: typ, Body: body})
	ok(t, err)
	return e.Sign(keys)
}

func appendOf(e *logs.Entry) sync.Append {
	return sync.Append{Seq: e.Seq, Prev: e.Prev, Hash: e.Hash(), Bytes: e.Encode()}
}

func accountLog(id logs.ID) logs.LogID { return logs.LogID{Kind: logs.KindAccount, ID: id} }

func TestNewConfig(t *testing.T) {
	cases := []struct {
		name, url string
		http      bool
		want      error
		origin    string
	}{
		{"https", "https://vault.example.org", false, nil, "https://vault.example.org"},
		{"trailing slash and port", "https://vault.example.org:8443/", false, nil, "https://vault.example.org:8443"},
		{"http refused", "http://vault.example.org", false, client.ErrInsecure, ""},
		{"http allowed for tests", "http://127.0.0.1:8080", true, nil, "http://127.0.0.1:8080"},
		{"other scheme", "ftp://vault.example.org", true, client.ErrInsecure, ""},
		{"no scheme", "vault.example.org", false, client.ErrInsecure, ""},
		{"unparsable", "https://vault.example.org/%zz", false, client.ErrConfig, ""},
		{"no host", "https:///path", false, client.ErrConfig, ""},
		{"user info", "https://user:pw@vault.example.org", false, client.ErrConfig, ""},
		{"path", "https://vault.example.org/api", false, client.ErrConfig, ""},
		{"query", "https://vault.example.org/?a=b", false, client.ErrConfig, ""},
		{"fragment", "https://vault.example.org/#x", false, client.ErrConfig, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := client.New(client.Config{Server: tc.url, AllowInsecureHTTP: tc.http})
			is(t, tc.name, err, tc.want)
			if tc.want == nil && c.Origin() != tc.origin {
				t.Fatalf("origin %q, want %q", c.Origin(), tc.origin)
			}
		})
	}
}

func TestAccountAndSignIn(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	if a.s.Account() != a.id {
		t.Fatal("session of another account")
	}
	if time.Until(a.s.Expires()) < time.Hour {
		t.Fatalf("expires %v", a.s.Expires())
	}
	got, err := a.s.GetLog(ctx, accountLog(a.id), 0)
	ok(t, err)
	if len(got) != 1 || !bytes.Equal(got[0], a.genesis.Encode()) {
		t.Fatalf("account log %d entries", len(got))
	}
	resolved, err := c.ResolveAccount(ctx, "alice")
	ok(t, err)
	if resolved != a.id {
		t.Fatal("ResolveAccount: wrong id")
	}
	_, err = c.ResolveAccount(ctx, "nobody")
	is(t, "unknown handle", err, sync.ErrNotFound)
	if rp, err := c.Anonymous().RelyingParty(ctx); err != nil || rp != "passkey.example.org" {
		t.Fatalf("relying party %q %v", rp, err)
	}
	f.hook("/symbolon.v1.AuthService/GetRelyingParty", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("no such call"))
	})
	_, err = c.Anonymous().RelyingParty(ctx)
	is(t, "no relying party", err, client.ErrUnimplemented)

	s, err := c.SignIn(ctx, a.id, a.device, a.keys)
	ok(t, err)
	_, err = s.GetLog(ctx, accountLog(a.id), 0)
	ok(t, err)
	_, err = c.SignIn(ctx, a.id, a.device, crypto.GenerateAuthorityKeys())
	is(t, "wrong authority keys", err, client.ErrUnauthenticated)
	_, err = c.SignIn(ctx, a.id, a.device, failing{})
	is(t, "failing signer", err, errSigner)

	// Another origin: the server's verification of the sign-in message fails (the origin is bound into it).
	other := f.client(func(cfg *client.Config) { cfg.Server = strings.Replace(f.origin, "127.0.0.1", "localhost", 1) })
	_, err = other.SignIn(ctx, a.id, a.device, a.keys)
	if err == nil {
		t.Fatal("sign-in for another origin accepted")
	}
}

var errSigner = errors.New("signer failed")

type failing struct{}

func (failing) Sign(string, []byte) (*crypto.Signature, error) { return nil, errSigner }

func TestCreateAccountRefused(t *testing.T) {
	f := newFake(t)
	c := f.client()
	device, keys := logs.NewID(), crypto.GenerateAuthorityKeys()
	g := genesis(t, logs.NewID(), device, keys)

	_, err := c.CreateAccount(ctx, "not-an-invite", "bob", g, keys)
	is(t, "invalid invite", err, sync.ErrForbidden)
	_, err = c.CreateAccount(ctx, f.invite(), "bob", g, failing{})
	is(t, "failing signer", err, errSigner)

	vault := *g
	vault.Log.Kind = logs.KindVault
	later := *g
	later.Seq = 1
	other := *g
	other.Type = logs.TypeAddAuthority
	body := *g
	body.Body = logs.RawCBOR{0xff}
	nb, err := logs.NewEntry(logs.Draft{Log: g.Log, Type: logs.TypeGenesis, Body: logs.GenesisBody{
		Authority: logs.AuthorityRecord{ID: device, Kind: logs.AuthorityDevice}}}) // bundle: null does not decode
	ok(t, err)
	noAuthority := *nb
	for name, e := range map[string]*logs.Entry{"vault log": &vault, "seq 1": &later, "type": &other, "body": &body,
		"no authority": &noAuthority, "nil": nil} {
		_, err := c.CreateAccount(ctx, f.invite(), "bob", e, keys)
		is(t, name, err, sync.ErrInvalid)
	}

	for name, token := range map[string]string{"not base64": "!!", "short": "AAAA"} {
		f.hook("/symbolon.v1.AuthService/CreateAccount", func(connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(&symbolonv1.CreateAccountResponse{SessionToken: token}), nil
		})
		_, err := c.CreateAccount(ctx, f.invite(), "bob", g, keys)
		is(t, name, err, client.ErrProtocol)
	}
}

// TestTransport runs every sync.Transport operation against the fake with pages of two entries.
func TestTransport(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	s := a.s

	// Account log: appends, pages, the identical repeat, a conflicting write, registration of added authorities.
	entries := []*logs.Entry{a.genesis}
	recovery := crypto.GenerateAuthorityKeys()
	rid := logs.NewID()
	for i := range 4 {
		var e *logs.Entry
		if i == 1 {
			e = next(t, entries[len(entries)-1], logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: logs.AuthorityRecord{
				ID: rid, Kind: logs.AuthorityRecovery, Bundle: logs.KeyOf(recovery.Bundle()), Name: []byte("r")}}, a.keys)
		} else {
			e = next(t, entries[len(entries)-1], logs.TypeSetMinVersion, map[string]uint64{"min_version": 1}, a.keys)
		}
		ok(t, s.AppendLog(ctx, accountLog(a.id), appendOf(e)))
		entries = append(entries, e)
	}
	ok(t, s.AppendLog(ctx, accountLog(a.id), appendOf(entries[2]))) // identical repeat
	ok(t, s.AppendLog(ctx, accountLog(a.id), appendOf(a.genesis)))  // the genesis CreateAccount stored
	conflicting := next(t, entries[1], logs.TypeSetMinVersion, map[string]uint64{"min_version": 2}, a.keys)
	is(t, "conflict", s.AppendLog(ctx, accountLog(a.id), appendOf(conflicting)), sync.ErrConflict)
	gap := next(t, entries[len(entries)-1], logs.TypeSetMinVersion, map[string]uint64{"min_version": 1}, a.keys)
	gap.Seq += 2
	is(t, "gap", s.AppendLog(ctx, accountLog(a.id), appendOf(gap)), sync.ErrSequence)
	got, err := s.GetLog(ctx, accountLog(a.id), 1)
	ok(t, err)
	if len(got) != 4 || !bytes.Equal(got[3], entries[4].Encode()) {
		t.Fatalf("account log from 1: %d entries", len(got))
	}
	rs, err := c.SignIn(ctx, a.id, rid, recovery) // registered by the add-authority append
	ok(t, err)
	ok(t, rs.SignOut(ctx))

	// Vault: create, log, heads, blobs (more than one batch).
	vault := logs.NewID()
	ok(t, s.CreateVault(ctx, vault))
	is(t, "vault taken", s.CreateVault(ctx, vault), sync.ErrConflict)
	vlog := logs.LogID{Kind: logs.KindVault, ID: vault}
	var prev *logs.Hash
	for seq := range uint64(3) {
		h := logs.Hash{byte(seq + 1)}
		ok(t, s.AppendLog(ctx, vlog, sync.Append{Seq: seq, Prev: prev, Hash: h, Bytes: []byte{byte(seq)}}))
		ok(t, s.PutHead(ctx, vault, sync.HeadAppend{Seq: seq, Prev: prev, Hash: h, Record: []byte{0xa0 + byte(seq)}}))
		prev = &h
	}
	is(t, "same head position", s.PutHead(ctx, vault, sync.HeadAppend{Seq: 2, Prev: prev, Hash: logs.Hash{9}, Record: []byte{1}}),
		sync.ErrConflict)
	vl, err := s.GetLog(ctx, vlog, 0)
	ok(t, err)
	heads, err := s.GetHeads(ctx, vault, 0)
	ok(t, err)
	if len(vl) != 3 || len(heads.Records) != 3 || heads.Records[2][0] != 0xa2 {
		t.Fatalf("vault log %d, heads %d", len(vl), len(heads.Records))
	}

	// An entry that names a head and the position of a head reach the server (SY-10).
	h3 := logs.Hash{4}
	bound := sync.Append{Seq: 3, Prev: prev, Hash: h3, Bytes: []byte{3}, Head: logs.NoHead()}
	is(t, "the empty chain", s.AppendLog(ctx, vlog, bound), sync.ErrConflict)
	bound.Head = logs.BindHead(logs.HeadRef{Seq: 2, Hash: logs.Hash{9}})
	is(t, "another head", s.AppendLog(ctx, vlog, bound), sync.ErrConflict)
	bound.Head = logs.BindHead(logs.HeadRef{Seq: 2, Hash: *prev})
	ok(t, s.AppendLog(ctx, vlog, bound))
	ok(t, s.AppendLog(ctx, vlog, bound)) // a repeated upload
	is(t, "only a vault log names heads", s.AppendLog(ctx, accountLog(a.id), sync.Append{Bytes: []byte{1},
		Head: logs.NoHead()}), sync.ErrInvalid)
	h := sync.HeadAppend{Seq: 3, LogSeq: 2, Prev: prev, Hash: h3, Record: []byte{1}}
	is(t, "a head for a position before the entry", s.PutHead(ctx, vault, h), sync.ErrConflict)
	h.LogSeq = 3
	ok(t, s.PutHead(ctx, vault, h))
	if page, err := s.GetHeads(ctx, vault, 0); err != nil || len(page.Records) != 4 {
		t.Fatalf("heads %+v %v", page, err)
	}
	item := logs.NewID()
	var refs []sync.BlobRef
	for rev := range uint64(10) {
		ok(t, s.PutBlobs(ctx, vault, sync.BlobData{Item: item, Rev: rev, Bytes: []byte{byte(rev)}}))
		refs = append(refs, sync.BlobRef{Item: item, Rev: rev, Hash: crypto.Hash([]byte{byte(rev)})})
	}
	revs := func(n uint64, size int) (sync.ID, []sync.BlobData) {
		blobs, id := []sync.BlobData{}, logs.NewID()
		for rev := range n {
			blobs = append(blobs, sync.BlobData{Item: id, Rev: rev, Bytes: make([]byte, size)})
		}
		return id, blobs
	}
	for _, tc := range []struct {
		name     string
		n        uint64
		size     int
		requests int
	}{{"none", 0, 1, 0}, {"by number", 600, 1, 3}, {"by size", 5, 200 << 10, 3}, {"the largest", 2, 1<<20 + 64<<10, 2}} {
		before := f.count("/symbolon.v1.VaultService/PutItemBlobs")
		_, blobs := revs(tc.n, tc.size)
		ok(t, s.PutBlobs(ctx, vault, blobs...))
		refs := []sync.BlobRef{{Item: logs.NewID()}} // absent
		for _, b := range blobs {
			refs = append(refs, sync.BlobRef{Item: b.Item, Rev: b.Rev, Hash: crypto.Hash(b.Bytes)})
		}
		back, err := s.GetBlobs(ctx, vault, refs)
		ok(t, err)
		if !reflect.DeepEqual(back, blobs) && len(back)+len(blobs) > 0 {
			t.Errorf("%s: %d of %d revisions read back in order", tc.name, len(back), len(blobs))
		}
		if got := f.count("/symbolon.v1.VaultService/PutItemBlobs") - before; got != tc.requests {
			t.Errorf("%s: %d requests, want %d", tc.name, got, tc.requests)
		}
	}
	id, blobsGap := revs(300, 1)
	blobsGap[299].Rev = 400
	is(t, "refused in the second request", s.PutBlobs(ctx, vault, blobsGap...), sync.ErrSequence)
	if _, stored := f.mem.Blob(vault, sync.BlobRef{Item: id, Rev: 255, Hash: crypto.Hash([]byte{0})}); !stored {
		t.Error("the first request was not stored")
	}
	is(t, "revision gap", s.PutBlobs(ctx, vault, sync.BlobData{Item: item, Rev: 12, Bytes: []byte{1}}), sync.ErrSequence)
	refs = append(refs, sync.BlobRef{Item: logs.NewID(), Rev: 0})
	blobs, err := s.GetBlobs(ctx, vault, refs)
	ok(t, err)
	if len(blobs) != 10 || blobs[9].Rev != 9 || blobs[9].Item != item {
		t.Fatalf("blobs %d", len(blobs))
	}
	none, err := s.GetBlobs(ctx, vault, nil)
	ok(t, err)
	if len(none) != 0 {
		t.Fatal("blobs without refs")
	}

	// Envelopes in pages; a taken id.
	seq := uint64(1)
	var first sync.Envelope
	for i := range 5 {
		e := sync.Envelope{ID: logs.NewID(), Recipient: []byte("wrap/keyring"), Payload: []byte{byte(i)}, LogSeq: &seq}
		if i == 0 {
			first = e
		}
		cursor, err := s.PutEnvelope(ctx, e)
		ok(t, err)
		if cursor != uint64(i+1) {
			t.Fatalf("cursor %d", cursor)
		}
	}
	_, err = s.PutEnvelope(ctx, first)
	is(t, "envelope id taken", err, sync.ErrConflict)
	envs, err := s.GetEnvelopes(ctx, []byte("wrap/keyring"), 1)
	ok(t, err)
	if len(envs) != 4 || envs[3].Cursor != 5 || *envs[0].LogSeq != 1 || envs[0].ID == (logs.ID{}) {
		t.Fatalf("envelopes %d", len(envs))
	}

	// Gossip: one record per authority, in pages.
	for i := range 3 {
		ok(t, s.PutGossip(ctx, gossipRecord(logs.ID{byte(i + 1)}, uint64(i))))
	}
	ok(t, s.PutGossip(ctx, gossipRecord(logs.ID{1}, 7)))
	gossip, err := s.GetGossip(ctx)
	ok(t, err)
	if len(gossip) != 3 {
		t.Fatalf("gossip %d records", len(gossip))
	}
	g, err := sync.DecodeGossipRecord(gossip[0])
	ok(t, err)
	if g.Counter != 7 {
		t.Fatalf("first record counter %d", g.Counter)
	}
	is(t, "not a gossip record", s.PutGossip(ctx, []byte{1}), sync.ErrInvalid)

	// Pairing (public creation and pickup) and confirmation.
	anon := c.Anonymous()
	pid := logs.NewID()
	_, err = anon.CreatePairing(ctx, pid, a.id, []byte("U"))
	is(t, "pairing without a window (05 PR-11)", err, sync.ErrForbidden)
	ok(t, s.OpenPairingWindow(ctx))
	poll, err := anon.CreatePairing(ctx, pid, a.id, []byte("U"))
	ok(t, err)
	_, err = anon.CreatePairing(ctx, pid, a.id, []byte("U"))
	is(t, "pairing id taken", err, sync.ErrConflict)
	ready, _, err := anon.TakePairingResponse(ctx, pid, poll)
	ok(t, err)
	if ready {
		t.Fatal("ready before the response")
	}
	req, err := s.GetPairingRequest(ctx, pid)
	ok(t, err)
	if string(req) != "U" {
		t.Fatal("pairing request")
	}
	ok(t, s.CompletePairing(ctx, pid, []byte("R")))
	ready, resp, err := anon.TakePairingResponse(ctx, pid, poll)
	ok(t, err)
	if !ready || string(resp) != "R" {
		t.Fatal("pairing response")
	}
	_, _, err = anon.TakePairingResponse(ctx, pid, poll)
	is(t, "taken twice", err, sync.ErrNotFound)
	_, err = s.GetPairingRequest(ctx, pid)
	is(t, "gone", err, sync.ErrNotFound)
	is(t, "complete gone", s.CompletePairing(ctx, pid, []byte("R")), sync.ErrNotFound)

	cid := logs.NewID()
	cpoll, err := s.CreateConfirmation(ctx, cid, []byte("Q"))
	ok(t, err)
	_, err = s.CreateConfirmation(ctx, cid, []byte("Q"))
	is(t, "confirmation id taken", err, sync.ErrConflict)
	q, err := s.GetConfirmationRequest(ctx, cid)
	ok(t, err)
	if string(q) != "Q" {
		t.Fatal("confirmation request")
	}
	ready, _, err = s.TakeConfirmationResponse(ctx, cid, cpoll)
	ok(t, err)
	if ready {
		t.Fatal("confirmation ready early")
	}
	ok(t, s.CompleteConfirmation(ctx, cid, []byte("C")))
	ready, resp, err = s.TakeConfirmationResponse(ctx, cid, cpoll)
	ok(t, err)
	if !ready || string(resp) != "C" {
		t.Fatal("confirmation response")
	}
	_, _, err = s.TakeConfirmationResponse(ctx, cid, cpoll)
	is(t, "confirmation taken twice", err, sync.ErrNotFound)
	_, err = s.GetConfirmationRequest(ctx, cid)
	is(t, "confirmation gone", err, sync.ErrNotFound)
	is(t, "confirmation complete gone", s.CompleteConfirmation(ctx, cid, []byte("C")), sync.ErrNotFound)

	// Recovery material in pages.
	kidSeq := uint64(2)
	kid := recovery.Kid()
	_, err = s.PutEnvelope(ctx, sync.Envelope{ID: logs.NewID(), Recipient: kid[:], LogSeq: &kidSeq, Payload: []byte("ak")})
	ok(t, err)
	m, err := anon.FetchRecovery(ctx, "alice")
	ok(t, err)
	if m.Account != a.id || len(m.Entries) != 5 || len(m.Envelopes) != 1 || *m.Envelopes[0].LogSeq != 2 {
		t.Fatalf("recovery material: %d entries, %d envelopes", len(m.Entries), len(m.Envelopes))
	}
	_, err = anon.FetchRecovery(ctx, "nobody")
	is(t, "unknown handle", err, sync.ErrNotFound)

	// Authorities.
	ok(t, s.RevokeAuthority(ctx, rid))
	is(t, "revoke unknown", s.RevokeAuthority(ctx, logs.NewID()), sync.ErrNotFound)
	f.mu.Lock()
	f.credentials["login-only"] = a.id
	f.mu.Unlock()
	ok(t, s.RevokeCredential(ctx, []byte("login-only")))
	is(t, "revoke a removed credential", s.RevokeCredential(ctx, []byte("login-only")), sync.ErrNotFound)
	_, err = c.SignIn(ctx, a.id, rid, recovery)
	is(t, "revoked authority", err, client.ErrUnauthenticated)
	ok(t, s.RegisterAuthority(ctx, a.device, logs.AuthorityDevice, a.keys.Bundle())) // again: accepted
	is(t, "unknown kind", s.RegisterAuthority(ctx, logs.NewID(), "machine", a.keys.Bundle()), sync.ErrInvalid)
	is(t, "no bundle", s.RegisterAuthority(ctx, logs.NewID(), logs.AuthorityDevice, nil), sync.ErrInvalid)
}

func gossipRecord(authority logs.ID, counter uint64) []byte {
	g := sync.GossipRecord{Authority: authority, Epoch: 0, Counter: counter, Sealed: []byte("sealed")}
	return g.Encode()
}

// TestLocalChecks: refusals before any request (sizes, phase 2 operations, other accounts).
func TestLocalChecks(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	s := a.s
	before := f.count("/symbolon.v1.AccountService/AppendAccountLogEntry")
	big := func(n int) []byte { return make([]byte, n+1) }
	v := logs.NewID()
	cases := []struct {
		name string
		err  error
		want error
	}{
		{"empty entry", s.AppendLog(ctx, accountLog(a.id), sync.Append{}), sync.ErrInvalid},
		{"entry too large", s.AppendLog(ctx, accountLog(a.id), sync.Append{Bytes: big(1 << 20)}), sync.ErrTooLarge},
		{"other account's log", s.AppendLog(ctx, accountLog(logs.NewID()), sync.Append{Bytes: []byte{1}}), sync.ErrForbidden},
		{"unknown log kind", s.AppendLog(ctx, logs.LogID{Kind: "group"}, sync.Append{Bytes: []byte{1}}), client.ErrUnimplemented},
		{"head too large", s.PutHead(ctx, v, sync.HeadAppend{Record: big(64 << 10)}), sync.ErrTooLarge},
		{"blob too large", s.PutBlobs(ctx, v, sync.BlobData{Bytes: big(1<<20 + 64<<10)}), sync.ErrTooLarge},
		{"empty recipient", second(s.PutEnvelope(ctx, sync.Envelope{Payload: []byte{1}})), sync.ErrInvalid},
		{"envelope too large", second(s.PutEnvelope(ctx, sync.Envelope{Recipient: []byte{1}, Payload: big(320 << 10)})), sync.ErrTooLarge},
		{"recipient too long", second(s.GetEnvelopes(ctx, big(64), 0)), sync.ErrTooLarge},
		{"pairing request too large", second(s.CreatePairing(ctx, v, v, big(16<<10))), sync.ErrTooLarge},
		{"pairing response too large", s.CompletePairing(ctx, v, big(384<<10)), sync.ErrTooLarge},
		{"confirmation request too large", second(s.CreateConfirmation(ctx, v, big(16<<10))), sync.ErrTooLarge},
		{"confirmation response too large", s.CompleteConfirmation(ctx, v, big(384<<10)), sync.ErrTooLarge},
		{"gossip too large", s.PutGossip(ctx, big(128<<10)), sync.ErrTooLarge},
		{"unknown log kind read", second(s.GetLog(ctx, logs.LogID{Kind: "group"}, 0)), client.ErrUnimplemented},
		{"envelope empty", second(s.PutVaultEnvelope(ctx, v, v, 0, nil)), sync.ErrInvalid},
		{"vault envelope too large", second(s.PutVaultEnvelope(ctx, v, v, 0, big(320<<10))), sync.ErrTooLarge},
		{"invite secret length", s.RedeemOrgInvite(ctx, v, []byte{1}), sync.ErrInvalid},
	}
	for _, tc := range cases {
		is(t, tc.name, tc.err, tc.want)
	}
	if f.count("/symbolon.v1.AccountService/AppendAccountLogEntry") != before {
		t.Fatal("a refused append reached the server")
	}
}

func second[T any](_ T, err error) error { return err }

// TestServerRefusals: the server's codes map to the errors of core/sync and this package.
func TestServerRefusals(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	cases := []struct {
		code connect.Code
		want error
	}{
		{connect.CodeAborted, sync.ErrConflict},
		{connect.CodeAlreadyExists, sync.ErrConflict},
		{connect.CodeFailedPrecondition, sync.ErrSequence},
		{connect.CodeNotFound, sync.ErrNotFound},
		{connect.CodePermissionDenied, sync.ErrForbidden},
		{connect.CodeResourceExhausted, sync.ErrRateLimited},
		{connect.CodeInvalidArgument, sync.ErrInvalid},
		{connect.CodeUnimplemented, client.ErrUnimplemented},
		{connect.CodeInternal, client.ErrServer},
		{connect.CodeUnavailable, client.ErrUnavailable},
	}
	for _, tc := range cases {
		f.hook("/symbolon.v1.VaultService/CreateVault", func(connect.AnyRequest) (connect.AnyResponse, error) {
			return nil, connect.NewError(tc.code, errors.New("refused"))
		})
		err := a.s.CreateVault(ctx, logs.NewID())
		is(t, tc.code.String(), err, tc.want)
		if connect.CodeOf(err) != tc.code {
			t.Fatalf("%v: the Connect error is not kept", tc.code)
		}
	}
}

// TestStorageFull: only the detail StorageQuotaExceeded under ResourceExhausted reads as a full quota (spec/04 IQ-1);
// it names the vault or the account and stays a refusal older callers know.
func TestStorageFull(t *testing.T) {
	f := newFake(t)
	a := create(t, f, f.client(), "alice")
	detail := func(m proto.Message) *connect.ErrorDetail {
		d, err := connect.NewErrorDetail(m)
		ok(t, err)
		return d
	}
	other := detail(&symbolonv1.ProofTimeRejected{})
	for _, tc := range []struct {
		name    string
		code    connect.Code
		details []*connect.ErrorDetail
		want    error
		text    string // "" when it is no full quota
	}{
		{"vault", connect.CodeResourceExhausted, []*connect.ErrorDetail{other, detail(&symbolonv1.StorageQuotaExceeded{})},
			sync.ErrRateLimited, "this vault"},
		{"account", connect.CodeResourceExhausted, []*connect.ErrorDetail{detail(&symbolonv1.StorageQuotaExceeded{Account: true})},
			sync.ErrRateLimited, "this account"},
		{"rate limit", connect.CodeResourceExhausted, []*connect.ErrorDetail{other}, sync.ErrRateLimited, ""},
		{"other code", connect.CodePermissionDenied, []*connect.ErrorDetail{detail(&symbolonv1.StorageQuotaExceeded{})},
			sync.ErrForbidden, ""},
	} {
		f.hook("/symbolon.v1.VaultService/CreateVault", func(connect.AnyRequest) (connect.AnyResponse, error) {
			ce := connect.NewError(tc.code, errors.New("refused"))
			for _, d := range tc.details {
				ce.AddDetail(d)
			}
			return nil, ce
		})
		err := a.s.CreateVault(ctx, logs.NewID())
		is(t, tc.name, err, tc.want)
		if errors.Is(err, client.ErrStorageFull) != (tc.text != "") || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// TestMaliciousResponses: malformed identifiers, pages that do not advance, and oversized responses fail.
func TestMaliciousResponses(t *testing.T) {
	f := newFake(t)
	c := f.client(func(cfg *client.Config) { cfg.MaxTotal = 64 })
	a := create(t, f, c, "alice")
	s := a.s
	v := logs.NewID()
	entry := func(seq uint64, n int) *symbolonv1.LogEntry {
		return &symbolonv1.LogEntry{Seq: seq, Entry: make([]byte, n)}
	}
	type hooked struct {
		name, procedure string
		res             any
		call            func() error
		want            error
	}
	cases := []hooked{
		{"log page empty but more", "/symbolon.v1.AccountService/GetAccountLog", &symbolonv1.GetAccountLogResponse{HasMore: true},
			func() error { return second(s.GetLog(ctx, accountLog(a.id), 0)) }, client.ErrProtocol},
		{"log page does not advance", "/symbolon.v1.VaultService/GetVaultLog",
			&symbolonv1.GetVaultLogResponse{Entries: []*symbolonv1.LogEntry{entry(0, 1)}, HasMore: true},
			func() error { return second(s.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: v}, 3)) }, client.ErrProtocol},
		{"log over the total limit", "/symbolon.v1.AccountService/GetAccountLog",
			&symbolonv1.GetAccountLogResponse{Entries: []*symbolonv1.LogEntry{entry(0, 65)}},
			func() error { return second(s.GetLog(ctx, accountLog(a.id), 0)) }, client.ErrLimit},
		{"heads do not advance", "/symbolon.v1.VaultService/GetHeads",
			&symbolonv1.GetHeadsResponse{Heads: []*symbolonv1.Head{{Seq: 0, Head: []byte{1}}}, HasMore: true},
			func() error { return second(s.GetHeads(ctx, v, 5)) }, client.ErrProtocol},
		{"heads with a gap", "/symbolon.v1.VaultService/GetHeads",
			&symbolonv1.GetHeadsResponse{Heads: []*symbolonv1.Head{{Seq: 5, Head: []byte{1}}, {Seq: 7, Head: []byte{1}}}},
			func() error { return second(s.GetHeads(ctx, v, 5)) }, client.ErrProtocol},
		{"heads over the limit", "/symbolon.v1.VaultService/GetHeads",
			&symbolonv1.GetHeadsResponse{Heads: []*symbolonv1.Head{{Head: make([]byte, 65)}}},
			func() error { return second(s.GetHeads(ctx, v, 0)) }, client.ErrLimit},
		{"blob with a short item id", "/symbolon.v1.VaultService/GetItemBlobs",
			&symbolonv1.GetItemBlobsResponse{Blobs: []*symbolonv1.ItemBlob{{ItemId: []byte{1}, Blob: []byte{1}}}},
			func() error { return second(s.GetBlobs(ctx, v, []sync.BlobRef{{}})) }, client.ErrProtocol},
		{"blobs over the limit", "/symbolon.v1.VaultService/GetItemBlobs",
			&symbolonv1.GetItemBlobsResponse{Blobs: []*symbolonv1.ItemBlob{{ItemId: make([]byte, 16), Blob: make([]byte, 65)}}},
			func() error { return second(s.GetBlobs(ctx, v, []sync.BlobRef{{}})) }, client.ErrLimit},
		{"envelope with a short id", "/symbolon.v1.AccountService/GetEnvelopes",
			&symbolonv1.GetEnvelopesResponse{Envelopes: []*symbolonv1.Envelope{{EnvelopeId: []byte{1}}}},
			func() error { return second(s.GetEnvelopes(ctx, []byte("r"), 0)) }, client.ErrProtocol},
		{"envelopes over the limit", "/symbolon.v1.AccountService/GetEnvelopes",
			&symbolonv1.GetEnvelopesResponse{Envelopes: []*symbolonv1.Envelope{{EnvelopeId: make([]byte, 16), Payload: make([]byte, 65)}}},
			func() error { return second(s.GetEnvelopes(ctx, []byte("r"), 0)) }, client.ErrLimit},
		{"envelope cursor does not advance", "/symbolon.v1.AccountService/GetEnvelopes",
			&symbolonv1.GetEnvelopesResponse{Envelopes: []*symbolonv1.Envelope{{EnvelopeId: make([]byte, 16), Cursor: 1}}, HasMore: true},
			func() error { return second(s.GetEnvelopes(ctx, []byte("r"), 1)) }, client.ErrProtocol},
		{"envelopes empty but more", "/symbolon.v1.AccountService/GetEnvelopes",
			&symbolonv1.GetEnvelopesResponse{HasMore: true},
			func() error { return second(s.GetEnvelopes(ctx, []byte("r"), 1)) }, client.ErrProtocol},
		{"recovery account id short", "/symbolon.v1.AccountService/FetchRecoveryMaterial",
			&symbolonv1.FetchRecoveryMaterialResponse{AccountId: []byte{1}},
			func() error { return second(c.Anonymous().FetchRecovery(ctx, "alice")) }, client.ErrProtocol},
		{"recovery envelope id short", "/symbolon.v1.AccountService/FetchRecoveryMaterial",
			&symbolonv1.FetchRecoveryMaterialResponse{AccountId: a.id[:], Envelopes: []*symbolonv1.Envelope{{EnvelopeId: []byte{1}}}},
			func() error { return second(c.Anonymous().FetchRecovery(ctx, "alice")) }, client.ErrProtocol},
		{"recovery over the limit", "/symbolon.v1.AccountService/FetchRecoveryMaterial",
			&symbolonv1.FetchRecoveryMaterialResponse{AccountId: a.id[:], Entries: []*symbolonv1.LogEntry{entry(0, 65)}},
			func() error { return second(c.Anonymous().FetchRecovery(ctx, "alice")) }, client.ErrLimit},
		{"recovery page does not advance", "/symbolon.v1.AccountService/FetchRecoveryMaterial",
			&symbolonv1.FetchRecoveryMaterialResponse{AccountId: a.id[:], HasMore: true},
			func() error { return second(c.Anonymous().FetchRecovery(ctx, "alice")) }, client.ErrProtocol},
		{"resolve with a short id", "/symbolon.v1.AuthService/ResolveAccount", &symbolonv1.ResolveAccountResponse{AccountId: []byte{1}},
			func() error { return second(c.ResolveAccount(ctx, "alice")) }, client.ErrProtocol},
		{"pairing poll token short", "/symbolon.v1.PairingService/CreatePairing", &symbolonv1.CreatePairingResponse{PollToken: []byte{1}},
			func() error { return second(c.Anonymous().CreatePairing(ctx, v, v, []byte{1})) }, client.ErrProtocol},
		{"confirmation poll token short", "/symbolon.v1.PairingService/CreateConfirmation",
			&symbolonv1.CreateConfirmationResponse{PollToken: []byte{1}},
			func() error { return second(s.CreateConfirmation(ctx, v, []byte{1})) }, client.ErrProtocol},
		{"gossip over the limit", "/symbolon.v1.AccountService/GetGossip",
			&symbolonv1.GetGossipResponse{Records: []*symbolonv1.Gossip{{AuthorityId: make([]byte, 16), Record: make([]byte, 65)}}},
			func() error { return second(s.GetGossip(ctx)) }, client.ErrLimit},
		{"gossip cursor does not advance", "/symbolon.v1.AccountService/GetGossip",
			&symbolonv1.GetGossipResponse{Records: []*symbolonv1.Gossip{{Record: []byte{1}}}, HasMore: true},
			func() error { return second(s.GetGossip(ctx)) }, client.ErrProtocol},
		{"gossip cursor malformed", "/symbolon.v1.AccountService/GetGossip",
			&symbolonv1.GetGossipResponse{Records: []*symbolonv1.Gossip{{AuthorityId: []byte{1}, Record: []byte{1}}}, HasMore: true},
			func() error { return second(s.GetGossip(ctx)) }, client.ErrProtocol},
	}
	for _, tc := range cases {
		f.hook(tc.procedure, func(connect.AnyRequest) (connect.AnyResponse, error) { return anyResponse(tc.res), nil })
		is(t, tc.name, tc.call(), tc.want)
		f.hook(tc.procedure, nil)
	}

	// The recovery material must name the same account on every page.
	pages := 0
	f.hook("/symbolon.v1.AccountService/FetchRecoveryMaterial", func(connect.AnyRequest) (connect.AnyResponse, error) {
		pages++
		acc := a.id
		if pages > 1 {
			acc = logs.NewID()
		}
		return anyResponse(&symbolonv1.FetchRecoveryMaterialResponse{AccountId: acc[:], Entries: []*symbolonv1.LogEntry{entry(0, 1)},
			HasMore: true}), nil
	})
	_, err := c.Anonymous().FetchRecovery(ctx, "alice")
	is(t, "recovery account changes", err, client.ErrProtocol)
}

func anyResponse(m any) connect.AnyResponse {
	switch r := m.(type) {
	case *symbolonv1.GetAccountLogResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetVaultLogResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetHeadsResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetItemBlobsResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetAttachmentChunkResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetEnvelopesResponse:
		return connect.NewResponse(r)
	case *symbolonv1.FetchRecoveryMaterialResponse:
		return connect.NewResponse(r)
	case *symbolonv1.ResolveAccountResponse:
		return connect.NewResponse(r)
	case *symbolonv1.CreatePairingResponse:
		return connect.NewResponse(r)
	case *symbolonv1.CreateConfirmationResponse:
		return connect.NewResponse(r)
	case *symbolonv1.ListVaultsResponse:
		return connect.NewResponse(r)
	case *symbolonv1.ListRequestLinksResponse:
		return connect.NewResponse(r)
	case *symbolonv1.ListOrgsResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetVaultEnvelopesResponse:
		return connect.NewResponse(r)
	case *symbolonv1.ListOrgInvitesResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetPeerAccountLogResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetOrgLogResponse:
		return connect.NewResponse(r)
	case *symbolonv1.GetGossipResponse:
		return connect.NewResponse(r)
	case *symbolonv1.ListShareLinksResponse:
		return connect.NewResponse(r)
	}
	panic("anyResponse: unknown type")
}

// TestSessionRenewal: a session the server ended signs in again once; without a signer, or when the authority is
// revoked, the caller gets ErrUnauthenticated.
func TestSessionRenewal(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	f.expire()
	_, err := a.s.GetLog(ctx, accountLog(a.id), 0)
	ok(t, err)
	if f.count("/symbolon.v1.AuthService/FinishAuthoritySignIn") != 1 {
		t.Fatal("no renewal")
	}

	_, err = c.Anonymous().GetLog(ctx, accountLog(logs.ID{}), 0)
	is(t, "anonymous", err, client.ErrUnauthenticated)
	is(t, "anonymous write", c.Anonymous().CreateVault(ctx, logs.NewID()), client.ErrUnauthenticated)

	ok(t, a.s.RevokeAuthority(ctx, a.device)) // ends the session; renewal with the same authority fails
	_, err = a.s.GetLog(ctx, accountLog(a.id), 0)
	is(t, "revoked", err, client.ErrUnauthenticated)

	b := create(t, f, c, "bob")
	ok(t, b.s.SignOut(ctx))
	if !b.s.Expires().IsZero() {
		t.Fatal("signed-out session keeps its expiry")
	}
	_, err = b.s.GetLog(ctx, accountLog(b.id), 0)
	is(t, "signed out", err, client.ErrUnauthenticated)
	is(t, "signed out twice", b.s.SignOut(ctx), client.ErrUnauthenticated)
}

// TestClockSkew (spec/05 SV-11): a request the server refuses only for the time of its proof is ErrClock with the
// difference the server reports, without a new sign-in (it would be refused the same way); after a plain refusal
// the renewal happens once and its retry reports the clock. A correct clock works again.
func TestClockSkew(t *testing.T) {
	f := newFake(t)
	var skew time.Duration
	c := f.client(func(cfg *client.Config) { cfg.Now = func() time.Time { return time.Now().Add(skew) } })
	a := create(t, f, c, "alice")
	renewals := func() int { return f.count("/symbolon.v1.AuthService/FinishAuthoritySignIn") }
	before := renewals()

	skew = 5 * time.Minute
	_, err := a.s.GetLog(ctx, accountLog(a.id), 0)
	is(t, "ahead", err, client.ErrClock)
	if errors.Is(err, client.ErrUnauthenticated) || renewals() != before {
		t.Fatalf("clock refusal renewed or reads as sign-in: %v", err)
	}
	var ce *client.ClockError
	if !errors.As(err, &ce) || ce.Offset > -4*time.Minute || ce.Offset < -6*time.Minute ||
		!strings.Contains(err.Error(), "behind this device's") {
		t.Fatalf("offset: %v", err)
	}

	skew = -3 * time.Minute
	f.expire()
	_, err = a.s.GetLog(ctx, accountLog(a.id), 0)
	is(t, "behind, after renewal", err, client.ErrClock)
	if renewals() != before+1 || !errors.As(err, &ce) || ce.Offset < 2*time.Minute || ce.Offset > 4*time.Minute ||
		!strings.Contains(err.Error(), "ahead of this device's") {
		t.Fatalf("renewal %d, offset: %v", renewals()-before, err)
	}

	skew = 0
	_, err = a.s.GetLog(ctx, accountLog(a.id), 0)
	ok(t, err)
}

// TestTransportLimits: TLS only, response size limits, no redirects, timeouts.
func TestTransportLimits(t *testing.T) {
	f := newFake(t)

	// A certificate the client does not trust.
	untrusting, err := client.New(client.Config{Server: f.origin})
	ok(t, err)
	_, err = untrusting.ResolveAccount(ctx, "alice")
	var uae x509.UnknownAuthorityError
	if !errors.As(err, &uae) {
		t.Fatalf("untrusted certificate: %v", err)
	}

	small := f.client(func(cfg *client.Config) { cfg.MaxResponse = 32 })
	for name, h := range map[string]http.HandlerFunc{
		"content length": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/proto")
			_, _ = w.Write(make([]byte, 64))
		},
		"chunked": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/proto")
			for range 8 {
				_, _ = w.Write(make([]byte, 8))
				w.(http.Flusher).Flush()
			}
		},
	} {
		f.mu.Lock()
		f.raw = h
		f.mu.Unlock()
		_, err := small.ResolveAccount(ctx, "alice")
		is(t, name, err, client.ErrLimit)
	}

	f.mu.Lock()
	f.raw = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.org/", http.StatusTemporaryRedirect)
	})
	f.mu.Unlock()
	_, err = f.client().ResolveAccount(ctx, "alice")
	if err == nil {
		t.Fatal("redirect followed")
	}

	release := make(chan struct{})
	f.mu.Lock()
	f.raw = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release })
	f.mu.Unlock()
	slow := f.client(func(cfg *client.Config) { cfg.Timeout = 50 * time.Millisecond })
	_, err = slow.ResolveAccount(ctx, "alice")
	close(release)
	if err == nil {
		t.Fatal("no timeout")
	}

	// Plain HTTP only with the explicit test option, and then it works.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"code":"not_found","message":"not found"}`)
	}))
	t.Cleanup(plain.Close)
	_, err = client.New(client.Config{Server: plain.URL})
	is(t, "http without the option", err, client.ErrInsecure)
	pc, err := client.New(client.Config{Server: plain.URL, AllowInsecureHTTP: true})
	ok(t, err)
	_, err = pc.ResolveAccount(ctx, "alice")
	is(t, "plain test server", err, sync.ErrNotFound)
}

// TestCustomRoundTripper: Config.RoundTripper replaces the HTTP transport; its errors reach the caller.
func TestCustomRoundTripper(t *testing.T) {
	errDown := errors.New("down")
	c, err := client.New(client.Config{Server: "https://vault.example.org", Now: time.Now,
		RoundTripper: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errDown })})
	ok(t, err)
	_, err = c.ResolveAccount(ctx, "alice")
	is(t, "transport error", err, errDown)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestReadErrors: refusals of list operations and of the check behind an append that lost its position.
func TestReadErrors(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	s := a.s
	v := logs.NewID()
	refuse := func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("denied"))
	}
	for procedure, call := range map[string]func() error{
		"/symbolon.v1.VaultService/GetHeads":     func() error { return second(s.GetHeads(ctx, v, 0)) },
		"/symbolon.v1.VaultService/GetItemBlobs": func() error { return second(s.GetBlobs(ctx, v, []sync.BlobRef{{}})) },
		"/symbolon.v1.AccountService/GetEnvelopes": func() error {
			return second(s.GetEnvelopes(ctx, []byte("r"), 0))
		},
		"/symbolon.v1.AccountService/GetGossip": func() error { return second(s.GetGossip(ctx)) },
		"/symbolon.v1.VaultService/GetVaultLog": func() error {
			return second(s.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: v}, 0))
		},
	} {
		f.hook(procedure, refuse)
		is(t, procedure, call(), sync.ErrForbidden)
		f.hook(procedure, nil)
	}

	// The position is taken and the stored entry cannot be read, or is missing: the conflict stands.
	taken := func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeAborted, errors.New("taken"))
	}
	f.hook("/symbolon.v1.AccountService/AppendAccountLogEntry", taken)
	f.hook("/symbolon.v1.AccountService/GetAccountLog", refuse)
	is(t, "unreadable", s.AppendLog(ctx, accountLog(a.id), appendOf(a.genesis)), sync.ErrConflict)
	f.hook("/symbolon.v1.AccountService/GetAccountLog", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return anyResponse(&symbolonv1.GetAccountLogResponse{}), nil
	})
	is(t, "missing", s.AppendLog(ctx, accountLog(a.id), appendOf(a.genesis)), sync.ErrConflict)
	f.hook("/symbolon.v1.AccountService/AppendAccountLogEntry", nil)
	f.hook("/symbolon.v1.AccountService/GetAccountLog", nil)

	// An uploaded account-log entry that does not decode cannot be registered.
	h := a.genesis.Hash()
	is(t, "not an entry", s.AppendLog(ctx, accountLog(a.id), sync.Append{Seq: 1, Prev: &h, Hash: logs.Hash{1}, Bytes: []byte{1}}),
		sync.ErrInvalid)
	bad := next(t, a.genesis, logs.TypeAddAuthority, map[string]uint64{"unknown": 1}, a.keys)
	bad.Seq, bad.Prev = 2, &logs.Hash{1}
	bad = bad.Sign(a.keys)
	is(t, "add-authority with a foreign body", s.AppendLog(ctx, accountLog(a.id), appendOf(bad)), sync.ErrInvalid)
}

// sessionKeys returns the public session keys of the fake's sessions.
func (f *fake) sessionKeys() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]byte
	for _, s := range f.sessions {
		out = append(out, s.key.Bytes())
	}
	return out
}

// TestRule_SV1_FreshSessionKey: every session gets a fresh session key, a renewal included; signing out discards it,
// so the session signs no further request.
func TestRule_SV1_FreshSessionKey(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	first := f.sessionKeys()
	if len(first) != 1 {
		t.Fatalf("%d sessions", len(first))
	}
	f.expire()
	_, err := a.s.GetLog(ctx, accountLog(a.id), 0)
	ok(t, err)
	second := f.sessionKeys()
	if len(second) != 1 || bytes.Equal(first[0], second[0]) {
		t.Fatal("the renewed session reuses the session key")
	}
	b := create(t, f, c, "bob")
	if keys := f.sessionKeys(); len(keys) != 2 || bytes.Equal(keys[0], keys[1]) {
		t.Fatal("two sessions share a key")
	}
	ok(t, b.s.SignOut(ctx))
	f.expire() // even if the server ended alice's session: bob's session has no key and no signer left
	_, err = b.s.GetLog(ctx, accountLog(b.id), 0)
	is(t, "signed out", err, client.ErrUnauthenticated)
	if len(f.sessionKeys()) != 0 {
		t.Fatal("a signed-out session signed in again")
	}
}
