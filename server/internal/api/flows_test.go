package api_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

func appendEntry(seq uint64, prev []byte) (*symbolonv1.LogAppend, []byte) {
	h := randBytes(32)
	return &symbolonv1.LogAppend{Seq: seq, PrevHash: prev, EntryHash: h, Entry: []byte("entry")}, h
}

func TestAccountLog(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")

	prev := alice.genesisHash
	for seq := uint64(1); seq <= 3; seq++ {
		entry, h := appendEntry(seq, prev)
		must(alice.acct.AppendAccountLogEntry(ctx, req(&symbolonv1.AppendAccountLogEntryRequest{Entry: entry})))
		prev = h
	}

	t.Run("one write per position", func(t *testing.T) {
		entry, _ := appendEntry(3, randBytes(32))
		_, err := alice.acct.AppendAccountLogEntry(ctx, req(&symbolonv1.AppendAccountLogEntryRequest{Entry: entry}))
		expect(t, "append with a stale prev", err, connect.CodeFailedPrecondition)
		var stored []byte
		if err := e.db.Admin.QueryRow(ctx, "select entry_hash from app.log_entries where log_id = $1 and seq = 2",
			alice.account).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		entry, _ = appendEntry(3, stored)
		_, err = alice.acct.AppendAccountLogEntry(ctx, req(&symbolonv1.AppendAccountLogEntryRequest{Entry: entry}))
		expect(t, "second write at seq 3", err, connect.CodeAborted)
	})
	t.Run("no gaps", func(t *testing.T) {
		entry, _ := appendEntry(9, prev)
		_, err := alice.acct.AppendAccountLogEntry(ctx, req(&symbolonv1.AppendAccountLogEntryRequest{Entry: entry}))
		expect(t, "append at seq 9", err, connect.CodeFailedPrecondition)
	})
	t.Run("genesis shape is validated", func(t *testing.T) {
		_, err := alice.acct.AppendAccountLogEntry(ctx, req(&symbolonv1.AppendAccountLogEntryRequest{
			Entry: &symbolonv1.LogAppend{Seq: 0, PrevHash: randBytes(32), EntryHash: randBytes(32), Entry: []byte("x")}}))
		expect(t, "seq 0 with prev_hash", err, connect.CodeInvalidArgument)
		_, err = alice.acct.AppendAccountLogEntry(ctx, req(&symbolonv1.AppendAccountLogEntryRequest{}))
		expect(t, "no entry", err, connect.CodeInvalidArgument)
	})
	t.Run("paging", func(t *testing.T) {
		res := must(alice.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{FromSeq: 0, PageSize: 2})))
		if len(res.Msg.GetEntries()) != 2 || !res.Msg.GetHasMore() || res.Msg.GetEntries()[0].GetSeq() != 0 {
			t.Fatalf("page 1: %d entries, more %v", len(res.Msg.GetEntries()), res.Msg.GetHasMore())
		}
		res = must(alice.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{FromSeq: 2})))
		if len(res.Msg.GetEntries()) != 2 || res.Msg.GetHasMore() || !bytes.Equal(res.Msg.GetEntries()[1].GetEntryHash(), prev) {
			t.Fatalf("page 2: %v", res.Msg)
		}
	})
	t.Run("another account sees only its own log", func(t *testing.T) {
		bob := e.signUp("bob")
		res := must(bob.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{})))
		if len(res.Msg.GetEntries()) != 1 || !bytes.Equal(res.Msg.GetEntries()[0].GetEntryHash(), bob.genesisHash) {
			t.Fatalf("bob sees %d entries", len(res.Msg.GetEntries()))
		}
	})
}

func TestCreateAccount(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	anon := e.anonymous()
	keys := crypto.GenerateAuthorityKeys()
	session := crypto.GenerateSessionKey().Public().Bytes()
	account, authority := randID(), randID()
	create := func(inv, handle string, signer *crypto.AuthorityKeys) error {
		msg := auth.SignInMessage(origin, account[:], authority[:], auth.InviteHash(inv), session)
		sig := must(signer.Sign(auth.LabelSignIn, msg))
		_, err := anon.auth.CreateAccount(ctx, req(&symbolonv1.CreateAccountRequest{InviteToken: inv, AccountId: account[:],
			Handle: handle, AuthorityId: authority[:], Bundle: keys.Bundle().Bytes(), Signature: sig.Bytes(),
			SessionKey: session, Genesis: &symbolonv1.LogAppend{EntryHash: randBytes(32), Entry: []byte("g")}}))
		return err
	}
	unknown, _ := auth.NewToken()
	expect(t, "unknown invite", create(unknown, "carol", keys), connect.CodePermissionDenied)
	inv := e.invite()
	expect(t, "signature by another key", create(inv, "carol", crypto.GenerateAuthorityKeys()), connect.CodeUnauthenticated)
	expect(t, "valid", create(inv, "carol", keys), 0)
	expect(t, "invite used twice", create(inv, "carol2", keys), connect.CodePermissionDenied)
	e.signUp("dave")
	account = randID()
	expect(t, "taken handle", create(e.invite(), "dave", keys), connect.CodeAlreadyExists)
	expect(t, "invalid handle", create(e.invite(), "Dave!", keys), connect.CodeInvalidArgument)

	_, err := anon.auth.CreateAccount(ctx, req(&symbolonv1.CreateAccountRequest{InviteToken: e.invite(), AccountId: account[:],
		Handle: "erin", AuthorityId: authority[:], Bundle: []byte("not a bundle"), Signature: []byte("x"),
		Genesis: &symbolonv1.LogAppend{EntryHash: randBytes(32), Entry: []byte("g")}}))
	expect(t, "invalid bundle", err, connect.CodeInvalidArgument)
	_, err = anon.auth.CreateAccount(ctx, req(&symbolonv1.CreateAccountRequest{InviteToken: e.invite(), AccountId: account[:],
		Handle: "erin", AuthorityId: authority[:], Bundle: keys.Bundle().Bytes(), Signature: []byte("x"),
		Genesis: &symbolonv1.LogAppend{Seq: 1, PrevHash: randBytes(32), EntryHash: randBytes(32), Entry: []byte("g")}}))
	expect(t, "genesis not at seq 0", err, connect.CodeInvalidArgument)

	res := must(anon.auth.ResolveAccount(ctx, req(&symbolonv1.ResolveAccountRequest{Handle: "carol"})))
	if !bytes.Equal(res.Msg.GetAccountId(), account[:]) && len(res.Msg.GetAccountId()) != 16 {
		t.Errorf("resolve: %x", res.Msg.GetAccountId())
	}
	_, err = anon.auth.ResolveAccount(ctx, req(&symbolonv1.ResolveAccountRequest{Handle: "nobody"}))
	expect(t, "resolve unknown handle", err, connect.CodeNotFound)
	// RI-8: the configured RP ID, before any account exists and without a session.
	if rp := must(anon.auth.GetRelyingParty(ctx, req(&symbolonv1.GetRelyingPartyRequest{}))); rp.Msg.GetRpId() != auth.DefaultRPID {
		t.Errorf("relying party %q", rp.Msg.GetRpId())
	}
}

func TestAuthoritySignIn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")

	t.Run("device signs in as itself", func(t *testing.T) {
		c, err := alice.signIn(alice.authority, alice.keys)
		if err != nil {
			t.Fatal(err)
		}
		must(c.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{})))
	})

	recovery, rkeys := alice.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_RECOVERY)
	t.Run("recovery authority certifies the session key of a new device", func(t *testing.T) {
		c, err := alice.signIn(recovery, rkeys)
		if err != nil {
			t.Fatal(err)
		}
		must(c.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{})))
	})
	finish := func(server string, authority store.ID, keys *crypto.AuthorityKeys, certified, sent []byte) error {
		anon := e.anonymous()
		begin := must(anon.auth.BeginAuthoritySignIn(ctx, req(&symbolonv1.BeginAuthoritySignInRequest{
			AccountId: alice.account[:], AuthorityId: authority[:]})))
		msg := auth.SignInMessage(server, alice.account[:], authority[:], begin.Msg.GetChallenge(), certified)
		sig := must(keys.Sign(auth.LabelSignIn, msg))
		f := &symbolonv1.FinishAuthoritySignInRequest{ChallengeId: begin.Msg.GetChallengeId(), AuthoritySignature: sig.Bytes(), SessionKey: sent}
		if _, err := anon.auth.FinishAuthoritySignIn(ctx, req(f)); err != nil {
			return err
		}
		_, err := anon.auth.FinishAuthoritySignIn(ctx, req(f))
		expect(t, "challenge reused", err, connect.CodeUnauthenticated)
		return nil
	}
	t.Run("the signature must certify the session key that is sent", func(t *testing.T) {
		a, b := crypto.GenerateSessionKey().Public().Bytes(), crypto.GenerateSessionKey().Public().Bytes()
		expect(t, "other session key", finish(origin, recovery, rkeys, a, b), connect.CodeUnauthenticated)
		expect(t, "certified session key", finish(origin, recovery, rkeys, a, a), 0)
		identity := append([]byte{1}, make([]byte, 31)...)
		expect(t, "small-order session key", finish(origin, recovery, rkeys, identity, identity), connect.CodeInvalidArgument)
	})
	t.Run("wrong signer, unknown authority, other server", func(t *testing.T) {
		_, err := alice.signIn(alice.authority, crypto.GenerateAuthorityKeys())
		expect(t, "signature by another key", err, connect.CodeUnauthenticated)
		_, err = alice.signIn(randID(), alice.keys)
		expect(t, "unknown authority", err, connect.CodeUnauthenticated)
		k := crypto.GenerateSessionKey().Public().Bytes()
		expect(t, "signed for another server", finish("https://other.example.org", alice.authority, alice.keys, k, k), connect.CodeUnauthenticated)
	})
	t.Run("revoking an authority ends its sessions", func(t *testing.T) {
		id, keys := alice.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE)
		c, err := alice.signIn(id, keys)
		if err != nil {
			t.Fatal(err)
		}
		must(alice.auth.RevokeAuthority(ctx, req(&symbolonv1.RevokeAuthorityRequest{AuthorityId: id[:]})))
		_, err = c.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{}))
		expect(t, "session of a revoked authority", err, connect.CodeUnauthenticated)
		_, err = alice.signIn(id, keys)
		expect(t, "sign-in of a revoked authority", err, connect.CodeUnauthenticated)
		_, err = alice.auth.RevokeAuthority(ctx, req(&symbolonv1.RevokeAuthorityRequest{AuthorityId: id[:]}))
		expect(t, "revoke twice", err, connect.CodeNotFound)
	})
	t.Run("register authority errors", func(t *testing.T) {
		_, err := alice.auth.RegisterAuthority(ctx, req(&symbolonv1.RegisterAuthorityRequest{
			AuthorityId: alice.authority[:], Kind: symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE, Bundle: alice.keys.Bundle().Bytes()}))
		expect(t, "same id and kid again", err, connect.CodeAlreadyExists)
		_, err = alice.auth.RegisterAuthority(ctx, req(&symbolonv1.RegisterAuthorityRequest{
			AuthorityId: randBytes(16), Kind: symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE, Bundle: []byte("junk")}))
		expect(t, "junk bundle", err, connect.CodeInvalidArgument)
		_, err = alice.auth.RegisterAuthority(ctx, req(&symbolonv1.RegisterAuthorityRequest{
			AuthorityId: randBytes(16), Bundle: alice.keys.Bundle().Bytes()}))
		expect(t, "unspecified kind", err, connect.CodeInvalidArgument)
	})
	t.Run("sign out", func(t *testing.T) {
		c, err := alice.signIn(alice.authority, alice.keys)
		if err != nil {
			t.Fatal(err)
		}
		must(c.auth.SignOut(ctx, req(&symbolonv1.SignOutRequest{})))
		_, err = c.auth.SignOut(ctx, req(&symbolonv1.SignOutRequest{}))
		expect(t, "after sign-out", err, connect.CodeUnauthenticated)
	})
	t.Run("disabled account", func(t *testing.T) {
		bob := e.signUp("bob")
		if _, err := e.db.Admin.Exec(ctx, "update app.accounts set disabled_at = now() where handle = 'bob'"); err != nil {
			t.Fatal(err)
		}
		_, err := bob.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{}))
		expect(t, "session of a disabled account", err, connect.CodeUnauthenticated)
		_, err = bob.signIn(bob.authority, bob.keys)
		expect(t, "sign-in of a disabled account", err, connect.CodeUnauthenticated)
	})
}

func TestRequestProof(t *testing.T) {
	e := newEnv(t)
	alice := e.signUp("alice")
	path := "/symbolon.v1.AccountService/GetAccountLog"
	body := []byte("{}")
	token := must(auth.ParseToken(alice.token))
	post := func(authz, proof string, b []byte) int {
		r, err := http.NewRequest(http.MethodPost, e.srv.URL+path, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if authz != "" {
			r.Header.Set(auth.HeaderAuthorization, authz)
		}
		if proof != "" {
			r.Header.Set(auth.HeaderProof, proof)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res.StatusCode
	}
	good := auth.SignRequest(alice.session, path, token, body, time.Now())
	if s := post("Symbolon "+alice.token, good, body); s != http.StatusOK {
		t.Fatalf("valid proof: %d", s)
	}
	for _, tc := range []struct {
		name, authz, proof string
		body               []byte
		want               int
	}{
		{"replayed proof", "Symbolon " + alice.token, good, body, http.StatusUnauthorized},
		{"no proof", "Symbolon " + alice.token, "", body, http.StatusUnauthorized},
		{"other body", "Symbolon " + alice.token, auth.SignRequest(alice.session, path, token, body, time.Now()), []byte(`{"pageSize":1}`), http.StatusUnauthorized},
		{"other procedure", "Symbolon " + alice.token, auth.SignRequest(alice.session, "/x/Y", token, body, time.Now()), body, http.StatusUnauthorized},
		{"stale proof", "Symbolon " + alice.token, auth.SignRequest(alice.session, path, token, body, time.Now().Add(-2*time.Minute)), body, http.StatusUnauthorized},
		{"other key", "Symbolon " + alice.token, auth.SignRequest(crypto.GenerateSessionKey(), path, token, body, time.Now()), body, http.StatusUnauthorized},
		{"bearer scheme", "Bearer " + alice.token, good, body, http.StatusUnauthorized},
		{"malformed token", "Symbolon abc", good, body, http.StatusUnauthorized},
		{"unknown token", "Symbolon " + strings.Repeat("A", 43), good, body, http.StatusUnauthorized},
		{"body too large", "Symbolon " + alice.token, good, make([]byte, auth.MaxBody+1), http.StatusRequestEntityTooLarge},
		{"anonymous call of a session method", "", "", body, http.StatusUnauthorized},
	} {
		if s := post(tc.authz, tc.proof, tc.body); s != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, s, tc.want)
		}
	}
	t.Run("a proof accepted by one instance is refused by another", func(t *testing.T) {
		st2, err := store.Open(context.Background(), e.db.AppURL, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st2.Close)
		wa, err := auth.NewWebAuthn(auth.DefaultRPID, []string{auth.DefaultOrigin}, nil)
		if err != nil {
			t.Fatal(err)
		}
		srv2 := httptest.NewServer(auth.Middleware(st2, time.Now, api.NewHandler(api.Config{Store: st2, WebAuthn: wa, Origin: origin, Log: testLog(st2, nil)})))
		t.Cleanup(srv2.Close)
		proof := auth.SignRequest(alice.session, path, token, body, time.Now())
		if s := post("Symbolon "+alice.token, proof, body); s != http.StatusOK {
			t.Fatalf("first instance: %d", s)
		}
		r, _ := http.NewRequest(http.MethodPost, srv2.URL+path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(auth.HeaderAuthorization, "Symbolon "+alice.token)
		r.Header.Set(auth.HeaderProof, proof)
		res := must(http.DefaultClient.Do(r))
		_ = res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("replay at the second instance: %d", res.StatusCode)
		}
	})
	r, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/no.such.Service/Method", nil)
	res := must(http.DefaultClient.Do(r))
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown service: %d", res.StatusCode)
	}
}

func TestVault(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	vault := randID()
	must(alice.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: vault[:]})))
	_, err := alice.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: vault[:]}))
	expect(t, "create twice", err, connect.CodeAlreadyExists)

	g, gh := appendEntry(0, nil)
	must(alice.vault.AppendVaultLogEntry(ctx, req(&symbolonv1.AppendVaultLogEntryRequest{VaultId: vault[:], Entry: g})))
	e1, _ := appendEntry(1, gh)
	must(alice.vault.AppendVaultLogEntry(ctx, req(&symbolonv1.AppendVaultLogEntryRequest{VaultId: vault[:], Entry: e1})))
	vl := must(alice.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]})))
	if len(vl.Msg.GetEntries()) != 2 {
		t.Fatalf("vault log: %d entries", len(vl.Msg.GetEntries()))
	}

	t.Run("heads chain", func(t *testing.T) {
		h0 := randBytes(32)
		must(alice.vault.PutHead(ctx, req(&symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)), Seq: 0, HeadHash: h0, Head: []byte("h0")})))
		_, err := alice.vault.PutHead(ctx, req(&symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)), Seq: 0, HeadHash: randBytes(32), Head: []byte("h0'")}))
		expect(t, "second head at seq 0", err, connect.CodeAborted)
		_, err = alice.vault.PutHead(ctx, req(&symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)), Seq: 1, PrevHash: randBytes(32), HeadHash: randBytes(32), Head: []byte("h1")}))
		expect(t, "head with a wrong prev", err, connect.CodeFailedPrecondition)
		must(alice.vault.PutHead(ctx, req(&symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)), Seq: 1, PrevHash: h0, HeadHash: randBytes(32), Head: []byte("h1")})))
		res := must(alice.vault.GetHeads(ctx, req(&symbolonv1.GetHeadsRequest{VaultId: vault[:], FromSeq: 1})))
		if len(res.Msg.GetHeads()) != 1 || string(res.Msg.GetHeads()[0].GetHead()) != "h1" {
			t.Fatalf("heads: %v", res.Msg)
		}
		res = must(alice.vault.GetHeads(ctx, req(&symbolonv1.GetHeadsRequest{VaultId: vault[:], PageSize: 1})))
		if !res.Msg.GetHasMore() {
			t.Error("has_more missing")
		}
	})
	t.Run("item revisions and audited fetch", func(t *testing.T) {
		item := randID()
		put := func(rev uint64) error {
			_, err := alice.vault.PutItemBlobs(ctx, req(&symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: item[:], Rev: rev, Blob: []byte{byte(rev)}}}}))
			return err
		}
		expect(t, "rev 1 before rev 0", put(1), connect.CodeFailedPrecondition)
		expect(t, "rev 0", put(0), 0)
		expect(t, "rev 0 again", put(0), connect.CodeAborted)
		expect(t, "rev 1", put(1), 0)
		// A race loser at rev 1 (spec/04 SY-6): other bytes are stored next to the revision, never instead of it.
		_, err := alice.vault.PutItemBlobs(ctx, req(&symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: item[:], Rev: 1, Blob: []byte{9}}}}))
		expect(t, "loser", err, 0)
		res := must(alice.vault.GetItemBlobs(ctx, req(&symbolonv1.GetItemBlobsRequest{VaultId: vault[:], Refs: []*symbolonv1.ItemRef{
			{ItemId: item[:], Rev: 0, BlobHash: blobHash("\x00")}, {ItemId: item[:], Rev: 1, BlobHash: blobHash("\x01")},
			{ItemId: item[:], Rev: 7, BlobHash: blobHash("\x01")}}})))
		if len(res.Msg.GetBlobs()) != 2 || res.Msg.GetBlobs()[1].GetBlob()[0] != 1 {
			t.Fatalf("blobs: %v", res.Msg)
		}
		_, err = alice.vault.GetItemBlobs(ctx, req(&symbolonv1.GetItemBlobsRequest{VaultId: vault[:], Refs: []*symbolonv1.ItemRef{
			{ItemId: item[:], Rev: 1}}}))
		expect(t, "ref without hash", err, connect.CodeInvalidArgument)
		var n int
		if err := e.db.Admin.QueryRow(ctx, `select count(*) from app.access_log where kind = 'item'
		    and account_id = $1 and object_id = $2 and authority_id is not null`, alice.account, uuidString(item)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 2 {
			t.Errorf("audit rows per fetched blob: %d, want 2", n)
		}
	})
	t.Run("strangers see nothing", func(t *testing.T) {
		bob := e.signUp("bob")
		_, err := bob.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]}))
		expect(t, "stranger reads the vault log", err, connect.CodePermissionDenied)
		_, err = bob.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: randBytes(16)}))
		expect(t, "unknown vault", err, connect.CodePermissionDenied)
	})
}

func uuidString(id store.ID) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i, c := range id {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			b.WriteByte('-')
		}
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

func TestEnvelopesAndRecovery(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	rid, rkeys := alice.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_RECOVERY)
	rkid := rkeys.Kid()
	other := randBytes(32)
	last := uint64(0)
	put := func(recipient []byte, seq *uint64, payload string) {
		res := must(alice.acct.PutEnvelope(ctx, req(&symbolonv1.PutEnvelopeRequest{EnvelopeId: randBytes(16),
			Recipient: recipient, LogSeq: seq, Payload: []byte(payload)})))
		if res.Msg.GetCursor() <= last {
			t.Errorf("cursor %d after %d", res.Msg.GetCursor(), last)
		}
		last = res.Msg.GetCursor()
	}
	one, two := uint64(1), uint64(2)
	put(rkid[:], &one, "old")
	put(rkid[:], &two, "new")
	put(other, nil, "wrap")

	res := must(alice.acct.GetEnvelopes(ctx, req(&symbolonv1.GetEnvelopesRequest{Recipient: rkid[:], PageSize: 1})))
	if len(res.Msg.GetEnvelopes()) != 1 || !res.Msg.GetHasMore() || string(res.Msg.GetEnvelopes()[0].GetPayload()) != "old" {
		t.Fatalf("page 1: %v", res.Msg)
	}
	res = must(alice.acct.GetEnvelopes(ctx, req(&symbolonv1.GetEnvelopesRequest{Recipient: rkid[:],
		AfterCursor: res.Msg.GetEnvelopes()[0].GetCursor()})))
	if len(res.Msg.GetEnvelopes()) != 1 || res.Msg.GetHasMore() || res.Msg.GetEnvelopes()[0].GetLogSeq() != 2 {
		t.Fatalf("page 2: %v", res.Msg)
	}
	id := randBytes(16)
	must(alice.acct.PutEnvelope(ctx, req(&symbolonv1.PutEnvelopeRequest{EnvelopeId: id, Recipient: other, Payload: []byte("x")})))
	_, err := alice.acct.PutEnvelope(ctx, req(&symbolonv1.PutEnvelopeRequest{EnvelopeId: id, Recipient: other, Payload: []byte("x")}))
	expect(t, "same envelope id", err, connect.CodeAlreadyExists)

	anon := e.anonymous()
	rec := must(anon.acct.FetchRecoveryMaterial(ctx, req(&symbolonv1.FetchRecoveryMaterialRequest{Handle: "alice"})))
	m := rec.Msg
	if !bytes.Equal(m.GetAccountId(), alice.account[:]) || len(m.GetEntries()) != 1 || len(m.GetEnvelopes()) != 1 ||
		string(m.GetEnvelopes()[0].GetPayload()) != "new" {
		t.Fatalf("recovery material: %v", m)
	}
	var n int
	if err := e.db.Admin.QueryRow(ctx, `select count(*) from app.access_log where kind = 'account-envelope'
	    and account_id is null and owner_account is not null and via = 'recovery'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("recovery fetch audit rows: %d", n)
	}
	_, err = anon.acct.FetchRecoveryMaterial(ctx, req(&symbolonv1.FetchRecoveryMaterialRequest{Handle: "nobody"}))
	expect(t, "unknown handle", err, connect.CodeNotFound)

	// A removed recovery authority gets nothing.
	must(alice.auth.RevokeAuthority(ctx, req(&symbolonv1.RevokeAuthorityRequest{AuthorityId: rid[:]})))
	rec = must(anon.acct.FetchRecoveryMaterial(ctx, req(&symbolonv1.FetchRecoveryMaterialRequest{Handle: "alice"})))
	if len(rec.Msg.GetEnvelopes()) != 0 {
		t.Errorf("envelopes of a removed recovery authority: %d", len(rec.Msg.GetEnvelopes()))
	}
	// 10 fetches per account and hour: 2 done, 8 more pass, the 11th is refused.
	for range 8 {
		_, err := anon.acct.FetchRecoveryMaterial(ctx, req(&symbolonv1.FetchRecoveryMaterialRequest{Handle: "alice"}))
		expect(t, "fetch within the limit", err, 0)
	}
	_, err = anon.acct.FetchRecoveryMaterial(ctx, req(&symbolonv1.FetchRecoveryMaterialRequest{Handle: "alice"}))
	expect(t, "fetch over the limit", err, connect.CodeResourceExhausted)
}

func TestPairingAndConfirmation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	bob := e.signUp("bob")
	anon := e.anonymous()

	openWindow := func(c *client) {
		t.Helper()
		must(c.pairing.OpenPairingWindow(ctx, req(&symbolonv1.OpenPairingWindowRequest{})))
	}
	pid := randBytes(16)
	_, err := anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: pid, AccountId: alice.account[:], Request: []byte("U")}))
	expect(t, "pairing without a window (PR-11)", err, connect.CodePermissionDenied)
	_, err = anon.pairing.OpenPairingWindow(ctx, req(&symbolonv1.OpenPairingWindowRequest{}))
	expect(t, "window without a session", err, connect.CodeUnauthenticated)
	openWindow(alice)
	created := must(anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: pid, AccountId: alice.account[:], Request: []byte("U")})))
	poll := created.Msg.GetPollToken()
	_, err = anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: pid, AccountId: alice.account[:], Request: []byte("U2")}))
	expect(t, "second U for the same pid", err, connect.CodeAlreadyExists)
	_, err = anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: randBytes(16), AccountId: randBytes(16), Request: []byte("U")}))
	expect(t, "unknown account", err, connect.CodeNotFound)

	took := must(anon.pairing.TakePairingResponse(ctx, req(&symbolonv1.TakePairingResponseRequest{PairingId: pid, PollToken: poll})))
	if took.Msg.GetReady() {
		t.Fatal("ready before completion")
	}
	_, err = bob.pairing.GetPairingRequest(ctx, req(&symbolonv1.GetPairingRequestRequest{PairingId: pid}))
	expect(t, "other account reads U", err, connect.CodeNotFound)
	got := must(alice.pairing.GetPairingRequest(ctx, req(&symbolonv1.GetPairingRequestRequest{PairingId: pid})))
	if string(got.Msg.GetRequest()) != "U" {
		t.Fatalf("request %q", got.Msg.GetRequest())
	}
	_, err = bob.pairing.CompletePairing(ctx, req(&symbolonv1.CompletePairingRequest{PairingId: pid, Response: []byte("evil")}))
	expect(t, "other account completes", err, connect.CodeNotFound)
	must(alice.pairing.CompletePairing(ctx, req(&symbolonv1.CompletePairingRequest{PairingId: pid, Response: []byte("R")})))
	_, err = alice.pairing.CompletePairing(ctx, req(&symbolonv1.CompletePairingRequest{PairingId: pid, Response: []byte("R2")}))
	expect(t, "complete twice", err, connect.CodeNotFound)
	_, err = anon.pairing.TakePairingResponse(ctx, req(&symbolonv1.TakePairingResponseRequest{PairingId: pid, PollToken: randBytes(32)}))
	expect(t, "wrong poll token", err, connect.CodeNotFound)
	took = must(anon.pairing.TakePairingResponse(ctx, req(&symbolonv1.TakePairingResponseRequest{PairingId: pid, PollToken: poll})))
	if !took.Msg.GetReady() || string(took.Msg.GetResponse()) != "R" {
		t.Fatalf("take: %v", took.Msg)
	}
	_, err = anon.pairing.TakePairingResponse(ctx, req(&symbolonv1.TakePairingResponseRequest{PairingId: pid, PollToken: poll}))
	expect(t, "take after delete", err, connect.CodeNotFound)

	_, err = anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: randBytes(16), AccountId: alice.account[:], Request: []byte("U")}))
	expect(t, "the completed pairing closed the window", err, connect.CodePermissionDenied)

	t.Run("pairings per window are bounded", func(t *testing.T) {
		openWindow(bob)
		var err error
		for range 9 {
			_, err = anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: randBytes(16), AccountId: bob.account[:], Request: []byte("U")}))
		}
		expect(t, "ninth pairing of the window", err, connect.CodeResourceExhausted)
		// OI-39: the occupied places do not block bob's real pairing; a new window starts from zero.
		openWindow(bob)
		_, err = anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: randBytes(16), AccountId: bob.account[:], Request: []byte("U")}))
		expect(t, "pairing in a new window", err, 0)
	})
	t.Run("expired pairings are gone", func(t *testing.T) {
		openWindow(alice)
		id := randBytes(16)
		c := must(anon.pairing.CreatePairing(ctx, req(&symbolonv1.CreatePairingRequest{PairingId: id, AccountId: alice.account[:], Request: []byte("U")})))
		if _, err := e.db.Admin.Exec(ctx, "update app.pairing_sessions set expires_at = now() - interval '1 second' where id = $1", id); err != nil {
			t.Fatal(err)
		}
		_, err := alice.pairing.GetPairingRequest(ctx, req(&symbolonv1.GetPairingRequestRequest{PairingId: id}))
		expect(t, "read an expired pairing", err, connect.CodeNotFound)
		_, err = anon.pairing.TakePairingResponse(ctx, req(&symbolonv1.TakePairingResponseRequest{PairingId: id, PollToken: c.Msg.GetPollToken()}))
		expect(t, "take an expired pairing", err, connect.CodeNotFound)
	})

	cid := randBytes(16)
	cc := must(alice.pairing.CreateConfirmation(ctx, req(&symbolonv1.CreateConfirmationRequest{ConfirmationId: cid, Request: []byte("Q")})))
	_, err = alice.pairing.CreateConfirmation(ctx, req(&symbolonv1.CreateConfirmationRequest{ConfirmationId: cid, Request: []byte("Q")}))
	expect(t, "same confirmation id", err, connect.CodeAlreadyExists)
	q := must(alice.pairing.GetConfirmationRequest(ctx, req(&symbolonv1.GetConfirmationRequestRequest{ConfirmationId: cid})))
	if string(q.Msg.GetRequest()) != "Q" {
		t.Fatalf("Q = %q", q.Msg.GetRequest())
	}
	tc := must(alice.pairing.TakeConfirmationResponse(ctx, req(&symbolonv1.TakeConfirmationResponseRequest{ConfirmationId: cid, PollToken: cc.Msg.GetPollToken()})))
	if tc.Msg.GetReady() {
		t.Fatal("ready before completion")
	}
	must(alice.pairing.CompleteConfirmation(ctx, req(&symbolonv1.CompleteConfirmationRequest{ConfirmationId: cid, Response: []byte("C")})))
	_, err = bob.pairing.TakeConfirmationResponse(ctx, req(&symbolonv1.TakeConfirmationResponseRequest{ConfirmationId: cid, PollToken: cc.Msg.GetPollToken()}))
	expect(t, "other account takes the confirmation", err, connect.CodeNotFound)
	tc = must(alice.pairing.TakeConfirmationResponse(ctx, req(&symbolonv1.TakeConfirmationResponseRequest{ConfirmationId: cid, PollToken: cc.Msg.GetPollToken()})))
	if !tc.Msg.GetReady() || string(tc.Msg.GetResponse()) != "C" {
		t.Fatalf("confirmation response: %v", tc.Msg)
	}
	// A pairing id cannot be used as a confirmation and the other way round.
	_, err = alice.pairing.GetConfirmationRequest(ctx, req(&symbolonv1.GetConfirmationRequestRequest{ConfirmationId: pid}))
	expect(t, "pairing id as confirmation", err, connect.CodeNotFound)
}

func TestWebAuthn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	authority := randID()
	key := newAuthenticator(t)

	begin := must(alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{AuthorityId: authority[:]})))
	_, err := alice.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
		ChallengeId: begin.Msg.GetChallengeId(), AttestationJson: key.attest(begin.Msg.GetOptionsJson(), map[string]any{"prf": map[string]any{"enabled": true}})}))
	expect(t, "registration with PRF output", err, connect.CodeInvalidArgument)

	begin = must(alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{AuthorityId: authority[:]})))
	bob := e.signUp("bob")
	_, err = bob.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
		ChallengeId: begin.Msg.GetChallengeId(), AttestationJson: key.attest(begin.Msg.GetOptionsJson(), nil)}))
	expect(t, "another account finishes the ceremony", err, connect.CodeNotFound)

	begin = must(alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{AuthorityId: authority[:]})))
	_, err = alice.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
		ChallengeId: begin.Msg.GetChallengeId(), AttestationJson: []byte(`{"clientExtensionResults":{}}`)}))
	expect(t, "malformed attestation", err, connect.CodeInvalidArgument)

	begin = must(alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{AuthorityId: authority[:]})))
	fin := must(alice.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
		ChallengeId: begin.Msg.GetChallengeId(), AttestationJson: key.attest(begin.Msg.GetOptionsJson(), nil)})))
	if !bytes.Equal(fin.Msg.GetCredentialId(), key.credID) {
		t.Fatal("credential id")
	}

	device := crypto.GenerateSessionKey()
	anon := e.anonymous()
	login := func(session *crypto.SessionKey, ext map[string]any) (*connect.Response[symbolonv1.FinishWebAuthnLoginResponse], error) {
		b, err := anon.auth.BeginWebAuthnLogin(ctx, req(&symbolonv1.BeginWebAuthnLoginRequest{AccountId: alice.account[:], SessionKey: session.Public().Bytes()}))
		if err != nil {
			return nil, err
		}
		if c := b.Msg.GetCredentials(); len(c) != 1 || !bytes.Equal(c[0].GetAuthorityId(), authority[:]) {
			t.Fatalf("credential refs: %v", c)
		}
		return anon.auth.FinishWebAuthnLogin(ctx, req(&symbolonv1.FinishWebAuthnLoginRequest{ChallengeId: b.Msg.GetChallengeId(),
			AssertionJson: key.assert(b.Msg.GetOptionsJson(), alice.account[:], ext)}))
	}
	_, err = login(device, map[string]any{"prf": map[string]any{"results": map[string]any{"first": "c2VjcmV0"}}})
	expect(t, "assertion with PRF results", err, connect.CodeInvalidArgument)
	res, err := login(device, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &client{e: e, account: alice.account, session: device, token: res.Msg.GetSessionToken()}
	c.connect()
	must(c.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{})))
	// The session is bound to the key named at begin; proofs by any other key fail.
	wrong := &client{e: e, account: alice.account, session: crypto.GenerateSessionKey(), token: res.Msg.GetSessionToken()}
	wrong.connect()
	_, err = wrong.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{}))
	expect(t, "proof by another session key", err, connect.CodeUnauthenticated)

	t.Run("cloned authenticator", func(t *testing.T) {
		key.count = 0
		_, err := login(device, nil)
		expect(t, "sign counter went backwards", err, connect.CodeUnauthenticated)
		key.count = 100
	})
	t.Run("session key must be valid", func(t *testing.T) {
		identity := append([]byte{1}, make([]byte, 31)...)
		_, err := anon.auth.BeginWebAuthnLogin(ctx, req(&symbolonv1.BeginWebAuthnLoginRequest{AccountId: alice.account[:], SessionKey: identity}))
		expect(t, "small-order session key", err, connect.CodeInvalidArgument)
		_, err = anon.auth.FinishWebAuthnLogin(ctx, req(&symbolonv1.FinishWebAuthnLoginRequest{ChallengeId: randBytes(16), AssertionJson: []byte("{}")}))
		expect(t, "unknown challenge", err, connect.CodeUnauthenticated)
	})
	t.Run("account without credentials", func(t *testing.T) {
		_, err := anon.auth.BeginWebAuthnLogin(ctx, req(&symbolonv1.BeginWebAuthnLoginRequest{AccountId: bob.account[:], SessionKey: device.Public().Bytes()}))
		expect(t, "login to an account without passkeys", err, connect.CodeNotFound)
	})
	t.Run("credential registered twice", func(t *testing.T) {
		b := must(alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{})))
		_, err := alice.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
			ChallengeId: b.Msg.GetChallengeId(), AttestationJson: key.attest(b.Msg.GetOptionsJson(), nil)}))
		if code(err) != connect.CodeAlreadyExists && code(err) != connect.CodeInvalidArgument {
			t.Errorf("re-registration: %v", err)
		}
	})
	t.Run("revoking the passkey authority ends its sessions", func(t *testing.T) {
		if _, err := e.db.Admin.Exec(ctx, `insert into app.authorities (account_id, id, kind, kid, bundle)
		    values ($1, $2, 'passkey', $3, $4)`, alice.account, authority, randBytes(32), []byte("b")); err != nil {
			t.Fatal(err)
		}
		must(alice.auth.RevokeAuthority(ctx, req(&symbolonv1.RevokeAuthorityRequest{AuthorityId: authority[:]})))
		_, err := c.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{}))
		expect(t, "session of a removed credential", err, connect.CodeUnauthenticated)
		_, err = anon.auth.BeginWebAuthnLogin(ctx, req(&symbolonv1.BeginWebAuthnLoginRequest{AccountId: alice.account[:], SessionKey: device.Public().Bytes()}))
		expect(t, "login with the removed credential", err, connect.CodeNotFound)
	})
}

// TestRevokeCredential (spec/05 §7 "Remove a login-only credential", RV-6, OI-298): a login-only credential
// registered without an authority signs in until RevokeCredential removes it; then its session ends at once and it no
// longer signs in. The credential of a passkey authority goes only with its authority.
func TestRevokeCredential(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	register := func(key *authenticator, authority []byte) []byte {
		b := must(alice.auth.BeginWebAuthnRegistration(ctx, req(&symbolonv1.BeginWebAuthnRegistrationRequest{AuthorityId: authority})))
		return must(alice.auth.FinishWebAuthnRegistration(ctx, req(&symbolonv1.FinishWebAuthnRegistrationRequest{
			ChallengeId: b.Msg.GetChallengeId(), AttestationJson: key.attest(b.Msg.GetOptionsJson(), nil)}))).Msg.GetCredentialId()
	}
	loginOnly, bound := newAuthenticator(t), newAuthenticator(t)
	loginID := register(loginOnly, nil)
	passkey := randID()
	boundID := register(bound, passkey[:])

	anon := e.anonymous()
	login := func(key *authenticator) (*client, error) {
		session := crypto.GenerateSessionKey()
		b, err := anon.auth.BeginWebAuthnLogin(ctx, req(&symbolonv1.BeginWebAuthnLoginRequest{AccountId: alice.account[:],
			SessionKey: session.Public().Bytes()}))
		if err != nil {
			return nil, err
		}
		res, err := anon.auth.FinishWebAuthnLogin(ctx, req(&symbolonv1.FinishWebAuthnLoginRequest{ChallengeId: b.Msg.GetChallengeId(),
			AssertionJson: key.assert(b.Msg.GetOptionsJson(), alice.account[:], nil)}))
		if err != nil {
			return nil, err
		}
		c := &client{e: e, account: alice.account, session: session, token: res.Msg.GetSessionToken()}
		c.connect()
		return c, nil
	}
	c, err := login(loginOnly)
	if err != nil {
		t.Fatal(err)
	}
	alive := func(c *client) error {
		_, err := c.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{}))
		return err
	}
	expect(t, "login-only session", alive(c), 0)
	revoke := func(by *client, id []byte) error {
		_, err := by.auth.RevokeCredential(ctx, req(&symbolonv1.RevokeCredentialRequest{CredentialId: id}))
		return err
	}

	expect(t, "empty credential id", revoke(alice, nil), connect.CodeInvalidArgument)
	expect(t, "credential id of 1024 bytes", revoke(alice, make([]byte, 1024)), connect.CodeInvalidArgument)
	expect(t, "another account revokes it", revoke(bob, loginID), connect.CodeNotFound)
	expect(t, "without account.write", revoke(alice.withPrivileges(store.AccountRead), loginID), connect.CodePermissionDenied)
	expect(t, "credential of a passkey authority", revoke(alice, boundID), connect.CodeNotFound)
	expect(t, "session survives the refusals", alive(c), 0)

	expect(t, "revoke", revoke(alice, loginID), 0)
	expect(t, "session of the removed credential", alive(c), connect.CodeUnauthenticated)
	_, err = login(loginOnly)
	expect(t, "login with the removed credential", err, connect.CodeUnauthenticated)
	expect(t, "revoke again", revoke(alice, loginID), connect.CodeNotFound)
	if _, err := login(bound); err != nil {
		t.Errorf("the passkey's credential stopped signing in: %v", err)
	}
	expect(t, "the device session", alive(alice), 0)
}

// Gossip (spec/07 §7): one record per registered authority, replaced on upload, paged by authority id, visible
// only to the own account.
func TestGossip(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	second, _ := alice.registerAuthority(symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE)

	put := func(c *client, authority store.ID, record string) error {
		_, err := c.acct.PutGossip(ctx, req(&symbolonv1.PutGossipRequest{AuthorityId: authority[:], Record: []byte(record)}))
		return err
	}
	all := func(c *client, size int32) map[store.ID]string {
		out := map[store.ID]string{}
		var after []byte
		for {
			res := must(c.acct.GetGossip(ctx, req(&symbolonv1.GetGossipRequest{AfterAuthorityId: after, PageSize: size})))
			for _, g := range res.Msg.GetRecords() {
				out[id16(g.GetAuthorityId())] = string(g.GetRecord())
				after = g.GetAuthorityId()
			}
			if !res.Msg.GetHasMore() {
				return out
			}
		}
	}

	expect(t, "first record", put(alice, alice.authority, "a1"), 0)
	expect(t, "replaced", put(alice, alice.authority, "a2"), 0)
	expect(t, "second authority", put(alice, second, "b1"), 0)
	expect(t, "unregistered authority", put(alice, randID(), "x"), connect.CodeInvalidArgument)
	expect(t, "another account's authority", put(alice, bob.authority, "x"), connect.CodeInvalidArgument)
	expect(t, "bob's own", put(bob, bob.authority, "bob"), 0)

	for _, size := range []int32{0, 1} {
		got := all(alice, size)
		if len(got) != 2 || got[alice.authority] != "a2" || got[second] != "b1" {
			t.Errorf("page size %d: %v", size, got)
		}
	}
	if got := all(bob, 0); len(got) != 1 || got[bob.authority] != "bob" {
		t.Errorf("bob sees %v", got)
	}
	_, err := alice.acct.GetGossip(ctx, req(&symbolonv1.GetGossipRequest{AfterAuthorityId: []byte{1}}))
	expect(t, "malformed cursor", err, connect.CodeInvalidArgument)
	_, err = alice.acct.PutGossip(ctx, req(&symbolonv1.PutGossipRequest{AuthorityId: alice.authority[:],
		Record: make([]byte, 128<<10+1)}))
	expect(t, "record too large", err, connect.CodeInvalidArgument)
}

func id16(b []byte) store.ID {
	var id store.ID
	copy(id[:], b)
	return id
}
