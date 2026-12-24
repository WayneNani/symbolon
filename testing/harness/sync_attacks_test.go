package harness_test

// Attack-matrix rows (spec/06-attack-matrix.md) that are decided end to end: devices with their own client state
// (core/sync) talk to a harness.Server that lies to them. Every lie must end in a typed error and leave the
// device's persisted state unchanged.

import (
	"bytes"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// entryAfter builds the account-log entry after last, signed by keys.
func entryAfter(t testing.TB, last *logs.Entry, typ string, body any, keys ...*crypto.AuthorityKeys) *logs.Entry {
	t.Helper()
	h := last.Hash()
	e, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: typ, Body: body})
	noErr(t, err)
	return e.Sign(keys...)
}

func lastEntry(d *account.Device) *logs.Entry {
	e, _ := d.Log().Entry(d.Log().Len() - 1)
	return e
}

func accountSel(d *account.Device) harness.Sel {
	return harness.Sel{Op: harness.OpGetLog, Kind: logs.KindAccount, ID: d.Log().Account()}
}

// TestAttack_BW03_KeyConnector: the server claims the account was converted to a key server. No client code path
// exists: the claim is an entry type no client knows (rejected, logs.ErrMalformed, or logs.ErrUnauthorised when it
// is not signed by an authority), the client sends nothing, and its state stays.
func TestAttack_BW03_KeyConnector(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	server := crypto.GenerateAuthorityKeys()
	body := map[string]any{"key_server": "https://keys.example.org", "bundle": server.Bundle().Bytes()}
	for name, keys := range map[string]*crypto.AuthorityKeys{"server-signed": server, "device-signed": stealKeys(t, x.d)} {
		conv := entryAfter(t, lastEntry(x.d), "convert-key-connector", body, keys)
		n.srv.Add(harness.Inject(accountSel(x.d), -1, conv.Encode()))
		before, since := x.e.State(), len(n.srv.Calls())
		_, err := x.e.SyncAccount(n.ctx)
		wantAny(t, name, err, logs.ErrMalformed, logs.ErrUnauthorised)
		unchanged(t, name, before, x.e.State())
		if w := n.writesBy("laptop", since); len(w) != 0 {
			t.Fatalf("%s: the client wrote %v", name, w)
		}
		n.srv.Reset()
	}
	noErr(t, x.sync())
}

// TestAttack_LP01_AdminReset: the server pushes an "admin reset" that adds an attacker bundle as authority and an
// AK envelope from it. The entry is unauthorised, the envelope is not bound to an entry its sender signed
// (logs.ErrEnvelope), and the device sends nothing.
func TestAttack_LP01_AdminReset(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	attacker := crypto.GenerateAuthorityKeys()
	rec := logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(attacker.Bundle()),
		Name: bytes.Repeat([]byte{1}, 60), Storage: logs.StorageSoftware}
	reset := entryAfter(t, lastEntry(y.d), logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: rec}, attacker)
	n.srv.Add(harness.Inject(accountSel(y.d), -1, reset.Encode()))
	before, since := y.e.State(), len(n.srv.Calls())
	_, err := y.e.SyncAccount(n.ctx)
	wantAny(t, "reset entry", err, logs.ErrUnauthorised)
	unchanged(t, "reset entry", before, y.e.State())
	n.srv.Reset()
	// An AK envelope "from the admin" for y's add-authority entry.
	yk := stealKeys(t, y.d)
	kid := yk.Kid()
	delivery, _ := y.d.Log().LatestAKDelivery(kid)
	ctx := logs.AKContextBytes(y.d.Log().Account(), delivery.Entry.Hash, nil)
	env := sealEnv(t, attacker, yk.Bundle(), ctx, logs.AKPayload{AK: bytes.Repeat([]byte{9}, 32)})
	sel := harness.Sel{Op: harness.OpGetEnvelopes}
	n.srv.Add(harness.DropAll(sel), harness.InjectEnvelope(sel, sync.Envelope{ID: logs.NewID(), Recipient: kid[:], Payload: env}))
	_, err = y.e.OpenAK(n.ctx, yk)
	wantAny(t, "reset envelope", err, logs.ErrEnvelope)
	if w := n.writesBy("phone", since); len(w) != 0 {
		t.Fatalf("the client wrote %v", w)
	}
}

// kdfScenario is BW07/LP04/DL04: no server-supplied KDF parameter is read anywhere. Statically, no package in core/
// imports a password KDF except the link password helper (crypto.PBKDF2, spec/08 §3, spec/18 §4), whose only callers
// are core/sharelink and core/requestlink with their format constant Iterations, and the KDFs of imported files (spec/11 IE-7), whose
// only callers are in core/importer, and no Transport method carries anything but opaque
// bytes, ids, positions and cursors. Dynamically, a parameter the server rewrites in a served object (the epoch in
// an item header) is rejected. The share-meta part of the rows (a meta with a KDF parameter is rejected) is in
// TestRule_A13_ShareLink.
func kdfScenario(t *testing.T) {
	forbidden := []string{"crypto/pbkdf2", "golang.org/x/crypto/argon2", "golang.org/x/crypto/scrypt",
		"golang.org/x/crypto/bcrypt", "golang.org/x/crypto/pbkdf2"}
	pbkdf2Helper := filepath.Join("..", "..", "core", "crypto", "caeadgcm.go")
	// The KDFs of imported files (spec/11 IE-7) take their parameters from a file the user imports, never from the
	// server; their only callers are in core/importer (checked below).
	importKDF := filepath.Join("..", "..", "core", "crypto", "legacy.go")
	// The SCRAM-SHA-256 verifiers of the broker's Postgres users (spec/22 BR-24) hash a password the broker made with
	// its own constant iteration count; no package in core/ calls it (checked below).
	scram := filepath.Join("..", "..", "core", "crypto", "scram.go")
	coreImports(t, func(path, imp string) {
		for _, f := range forbidden {
			if imp == f && (imp != "crypto/pbkdf2" || (path != pbkdf2Helper && path != importKDF && path != scram)) {
				t.Errorf("%s imports %s", path, imp)
			}
		}
	})
	coreCalls(t, "crypto.SCRAMSHA256(", func(path, line string) {
		t.Errorf("%s computes a SCRAM verifier in core: %s", path, line)
	})
	importer := filepath.Join("..", "..", "core", "importer") + string(filepath.Separator)
	for _, call := range []string{"crypto.PBKDF2SHA256(", "crypto.Argon2(", "crypto.KDBXAESKDF(", "f.Open(passphrase)"} {
		coreCalls(t, call, func(path, line string) {
			if !strings.HasPrefix(path, importer) {
				t.Errorf("%s derives a key from file parameters outside core/importer: %s", path, line)
			}
		})
	}
	calls := 0
	linkPkgs := []string{filepath.Join("..", "..", "core", "sharelink") + string(filepath.Separator),
		filepath.Join("..", "..", "core", "requestlink") + string(filepath.Separator)}
	coreCalls(t, "crypto.PBKDF2(", func(path, line string) {
		calls++
		inLink := strings.HasPrefix(path, linkPkgs[0]) || strings.HasPrefix(path, linkPkgs[1])
		if !inLink || !strings.Contains(line, ", Iterations, ") {
			t.Errorf("%s calls crypto.PBKDF2 with parameters that are not the link format constants: %s", path, line)
		}
	})
	if calls != 2 {
		t.Errorf("crypto.PBKDF2 has %d callers in core, want exactly core/sharelink and core/requestlink", calls)
	}
	allowed := map[string]bool{"context.Context": true, "logs.LogID": true, "logs.ID": true, "uint64": true, "[]uint8": true,
		"[][]uint8": true, "string": true, "bool": true, "error": true, "sync.Append": true, "sync.HeadAppend": true,
		"[]sync.BlobRef": true, "[]sync.BlobData": true, "sync.BlobData": true, "sync.Envelope": true,
		"[]sync.Envelope": true, "sync.RecoveryMaterial": true, "logs.Hash": true, "[]sync.Membership": true,
		"[]sync.OrgInvite": true, "[]sync.RelayedProposal": true, "sync.HeadPage": true}
	allowed["logs.HeadBinding"] = true       // a number and a hash that the client compares with what it computed (04 SY-10)
	page := reflect.TypeFor[sync.HeadPage]() // its fields are held to the same list
	for i := range page.NumField() {
		if f := page.Field(i); !allowed[f.Type.String()] {
			t.Errorf("HeadPage.%s is %s", f.Name, f.Type)
		}
	}
	tr := reflect.TypeFor[sync.Transport]()
	for i := range tr.NumMethod() {
		m := tr.Method(i).Type
		for j := range m.NumIn() {
			if !allowed[m.In(j).String()] {
				t.Errorf("Transport.%s takes %s", tr.Method(i).Name, m.In(j))
			}
		}
		for j := range m.NumOut() {
			if !allowed[m.Out(j).String()] {
				t.Errorf("Transport.%s returns %s", tr.Method(i).Name, m.Out(j))
			}
		}
	}
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("a"))
	n.srv.Add(rewriteBlobs(n, y.vault, func(_ logs.ID, _ uint64, b []byte) []byte {
		bl := itemsDecode(t, b)
		bl.Header.Epoch = 7
		return itemsEnc(t, bl)
	})...)
	before := y.e.State()
	wantAny(t, "epoch", y.sync(), items.ErrIntegrity)
	unchanged(t, "epoch", before, y.e.State())
}

// coreImports calls fn for every import of every non-test Go file in core/.
func coreImports(t *testing.T, fn func(path, imp string)) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join("..", "..", "core"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			fn(path, p)
		}
		return nil
	})
	noErr(t, err)
}

// coreCalls calls fn for every line of a non-test Go file in core/ outside core/crypto that contains call.
func coreCalls(t *testing.T, call string, fn func(path, line string)) {
	t.Helper()
	err := filepath.WalkDir(filepath.Join("..", "..", "core"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, call) {
				fn(path, line)
			}
		}
		return nil
	})
	noErr(t, err)
}

func TestAttack_BW07_KDFParams(t *testing.T) { kdfScenario(t) }

func TestAttack_LP04_KDFParams(t *testing.T) { kdfScenario(t) }

func TestAttack_DL04_KDFParams(t *testing.T) { kdfScenario(t) }

// cbcBlob is an item in a CBC format of another product (paper BW11, DL03).
func cbcBlob(t testing.TB) []byte {
	return encode(t, map[string]any{"v": uint64(1), "alg": "aes-256-cbc", "iv": bytes.Repeat([]byte{1}, 16),
		"ct": bytes.Repeat([]byte{2}, 64), "mac": bytes.Repeat([]byte{3}, 32)})
}

// TestAttack_BW11_CBCKey: the server serves CBC-format blobs (and a CBC-format keyring wrap). There is a single
// format and no legacy path: items.ErrUnknownFormat; the wrap opens nothing.
func TestAttack_BW11_CBCKey(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("a"))
	cbc := cbcBlob(t)
	n.srv.Add(rewriteBlobs(n, y.vault, func(logs.ID, uint64, []byte) []byte { return cbc })...)
	before := y.e.State()
	wantAny(t, "cbc blob", y.sync(), items.ErrUnknownFormat)
	unchanged(t, "cbc blob", before, y.e.State())
	n.srv.Reset()
	// A keyring wrap in CBC format: no key is loaded from it.
	n.srv.Add(harness.Drop(harness.Sel{Op: harness.OpGetEnvelopes}, func(_ int, b []byte) bool { return true }),
		harness.InjectEnvelope(harness.Sel{Op: harness.OpGetEnvelopes}, sync.Envelope{ID: logs.NewID(),
			Recipient: sync.WrapRecipient(account.BlobKeyring), Payload: cbc}))
	y.reopen()
	got, err := y.e.LoadKeyring(n.ctx, y.d)
	noErr(t, err)
	if got != 0 {
		t.Fatal("a CBC wrap yielded a key")
	}
}

// TestAttack_DL03_CBCInjection: the server injects a new item in CBC format into a head's change list.
func TestAttack_DL03_CBCInjection(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("a"))
	cbc, item := cbcBlob(t), logs.NewID()
	n.srv.Add(harness.Mutation{Name: "inject-change", Sel: harness.Sel{Op: harness.OpGetHeads, ID: y.vault},
		Edit: func(_ harness.Call, p *harness.Payload) {
			last := len(p.Bytes) - 1
			rec, err := sync.DecodeHeadRecord(p.Bytes[last])
			if err != nil {
				return
			}
			rec.Changes = append(rec.Changes, items.Triple{Item: items.ID(item), Blob: items.Hash(crypto.Hash(cbc))})
			p.Bytes[last] = rec.Encode()
		}})
	n.srv.Add(harness.Mutation{Name: "serve-cbc", Sel: harness.Sel{Op: harness.OpGetBlobs, ID: y.vault},
		Edit: func(_ harness.Call, p *harness.Payload) {
			p.Blobs = append(p.Blobs, sync.BlobData{Item: item, Bytes: cbc})
		}})
	before := y.e.State()
	wantAny(t, "cbc item", y.sync(), items.ErrUnknownFormat)
	unchanged(t, "cbc item", before, y.e.State())
}

// TestAttack_DL05_CBCDowngrade: the server announces an older format version for log entries and blobs:
// logs.ErrUnsupportedVersion and items.ErrUnknownFormat.
func TestAttack_DL05_CBCDowngrade(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("a"))
	n.srv.Add(harness.Downgrade(accountSel(y.d), 0))
	before := y.e.State()
	wantAny(t, "entries", y.sync(), logs.ErrUnsupportedVersion)
	unchanged(t, "entries", before, y.e.State())
	n.srv.Reset()
	n.srv.Add(rewriteBlobs(n, y.vault, func(_ logs.ID, _ uint64, b []byte) []byte {
		bl := itemsDecode(t, b)
		bl.Header.V = 0
		return itemsEnc(t, bl)
	})...)
	wantAny(t, "blobs", y.sync(), items.ErrUnknownFormat)
	unchanged(t, "blobs", before, y.e.State())
}

// TestAttack_DL06_Timing: a CAEAD failure at the commitment and one at the tag reach the client as the same error
// (CA-5), even from an adversary who re-signs the blob; the commitment is compared in constant time (static check).
// A timing measurement is not part of the test suite (no flaky tests); the constant-time comparison is.
func TestAttack_DL06_Timing(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("a"))
	errs := map[string]error{}
	for name, pos := range map[string]func(body []byte) int{
		"commitment": func([]byte) int { return crypto.NonceSize },
		"tag":        func(b []byte) int { return len(b) - 1 },
	} {
		n.srv.Reset()
		n.srv.Add(rewriteBlobs(n, y.vault, func(_ logs.ID, _ uint64, b []byte) []byte {
			bl := itemsDecode(t, b)
			bl.Body = bytes.Clone(bl.Body)
			bl.Body[pos(bl.Body)] ^= 1
			bl.sign(t, x.d.Identity())
			return itemsEnc(t, bl)
		})...)
		err := y.sync()
		wantAny(t, name, err, crypto.ErrAuth)
		errs[name] = err
	}
	if errs["commitment"].Error() != errs["tag"].Error() {
		t.Fatalf("different errors: %v / %v", errs["commitment"], errs["tag"])
	}
	src, err := os.ReadFile(filepath.Join("..", "..", "core", "crypto", "caead.go"))
	noErr(t, err)
	if !bytes.Contains(src, []byte("subtle.ConstantTimeCompare(commit, want)")) {
		t.Fatal("the CAEAD commitment is not compared in constant time")
	}
}

// TestRule_R11_Signcryption: an AK envelope whose HPKE ciphertext was modified, one signcrypted by an authority
// that did not sign the delivering entry, and a TK envelope signcrypted by a non-admin are rejected
// (logs.ErrEnvelope, SC-1…SC-6).
func TestRule_R11_Signcryption(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	z := x.pair("tablet")
	yk := stealKeys(t, y.d)
	kid := yk.Kid()
	delivery, _ := y.d.Log().LatestAKDelivery(kid)
	ctx := logs.AKContextBytes(y.d.Log().Account(), delivery.Entry.Hash, nil)
	payload := logs.AKPayload{AK: x.d.AK()}
	genuine := sealEnv(t, stealKeys(t, x.d), yk.Bundle(), ctx, payload)
	var w map[string]any
	noErr(t, cbor.Unmarshal(genuine, &w))
	ct := bytes.Clone(w["ct"].([]byte))
	ct[len(ct)/2] ^= 1
	w["ct"] = ct
	for name, env := range map[string][]byte{
		"modified-ciphertext": encode(t, w),
		"non-signer":          sealEnv(t, stealKeys(t, z.d), yk.Bundle(), ctx, payload),
	} {
		n.srv.Reset()
		sel := harness.Sel{Op: harness.OpGetEnvelopes}
		n.srv.Add(harness.DropAll(sel), harness.InjectEnvelope(sel, sync.Envelope{ID: logs.NewID(), Recipient: kid[:], Payload: env}))
		_, err := y.e.OpenAK(n.ctx, yk)
		wantAny(t, name, err, logs.ErrEnvelope)
	}
	n.srv.Reset()
	n.srv.Add(harness.DropAll(harness.Sel{Op: harness.OpGetEnvelopes}), harness.InjectEnvelope(harness.Sel{Op: harness.OpGetEnvelopes},
		sync.Envelope{ID: logs.NewID(), Recipient: kid[:], Payload: genuine}))
	if _, err := y.e.OpenAK(n.ctx, yk); err != nil {
		t.Fatalf("genuine envelope: %v", err)
	}
	n.srv.Reset()
	// A TK envelope of a shared vault signcrypted by a member without admin rights (grant envelopes travel through
	// a phase-2 RPC; the client check is the same).
	a, b := n.create("alice"), n.create("bob")
	v := shareVault(t, n, a, b)
	tkp := encode(t, logs.TKPayload{First: 0, TKs: [][]byte{v.tk}})
	env := sealEnv(t, b.d.Identity(), b.d.Identity().Bundle(), logs.TKContextBytes(v.id, 0, n.acct(b.d)), tkp)
	_ = tkp
	err := sync.NewKeyring().AddEnvelope(b.e.VaultLog(v.id), b.d.Identity(), n.acct(b.d), v.grant.Hash(), env)
	wantAny(t, "non-admin TK envelope", err, logs.ErrEnvelope)
}

// TestRule_R12_NoSelfPKE: across account creation, passkeys, recovery codes, pairing, removal and rotation, no
// envelope the clients store is signcrypted to one of the account's own identity bundles (TK-2: own TKs live in the
// keyring under AK, never in a PKE to self).
func TestRule_R12_NoSelfPKE(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	out, err := x.d.AddPasskey(bytes.Repeat([]byte{1}, 32), logs.NewID(), []byte("cred"), true, "key")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	_, out, err = x.d.AddRecoveryCodes()
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	y := x.pair("phone")
	noErr(t, x.e.SyncVaultLog(n.ctx, x.vault))
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), y.d.Authority())
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	l := x.d.Log()
	identities := map[crypto.Kid]bool{}
	for _, ep := range l.Epochs() {
		identities[ep.Identity.Kid()] = true
	}
	sc := 0
	for _, e := range n.back.Envelopes(l.Account()) {
		if bytes.HasPrefix(e.Recipient, []byte("wrap/")) {
			continue
		}
		var w struct {
			Recipient []byte `cbor:"recipient"`
		}
		var m map[string]any
		noErr(t, cbor.Unmarshal(e.Payload, &m))
		w.Recipient, _ = m["recipient"].([]byte)
		k := crypto.Kid(w.Recipient)
		if identities[k] {
			t.Fatalf("an envelope is signcrypted to the account's own identity %v", k)
		}
		if !bytes.Equal(w.Recipient, e.Recipient) {
			t.Fatal("envelope recipient and storage tag differ")
		}
		if _, ok := authorityByKid(l, k); !ok {
			t.Fatalf("an envelope is addressed to %v, which is no authority of the account", k)
		}
		sc++
	}
	if sc < 10 {
		t.Fatalf("only %d envelopes inspected", sc)
	}
}

func authorityByKid(l *logs.AccountLog, k crypto.Kid) (*logs.Authority, bool) {
	for _, a := range l.Authorities() {
		if a.Kid() == k {
			return a, true
		}
	}
	return nil, false
}

// TestRule_G9_NewAuthority: an authority the server adds without a log entry is unusable (no entry delivers an AK
// to it; an entry it signs itself is unauthorised); one added with an entry is announced on every device (AL-11).
func TestRule_G9_NewAuthority(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	attacker := crypto.GenerateAuthorityKeys()
	kid := attacker.Kid()
	env := sealEnv(t, stealKeys(t, x.d), attacker.Bundle(), logs.AKContextBytes(n.acct(x.d), lastEntry(x.d).Hash(), nil),
		logs.AKPayload{AK: x.d.AK()})
	n.srv.Add(harness.InjectEnvelope(harness.Sel{Op: harness.OpGetEnvelopes}, sync.Envelope{ID: logs.NewID(), Recipient: kid[:], Payload: env}))
	if _, err := y.e.OpenAK(n.ctx, attacker); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("an authority without entry obtained an AK: %v", err)
	}
	rec := logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(attacker.Bundle()),
		Name: bytes.Repeat([]byte{1}, 60), Storage: logs.StorageSoftware}
	n.srv.Add(harness.Inject(accountSel(y.d), -1, entryAfter(t, lastEntry(y.d), logs.TypeAddAuthority,
		logs.AddAuthorityBody{Authority: rec}, attacker).Encode()))
	before := y.e.State()
	_, err := y.e.SyncAccount(n.ctx)
	wantAny(t, "self-added authority", err, logs.ErrUnauthorised)
	unchanged(t, "self-added authority", before, y.e.State())
	n.srv.Reset()
	// With an entry: the other device is told who added what.
	pk := logs.NewID()
	out, err := x.d.AddPasskey(bytes.Repeat([]byte{2}, 32), pk, []byte("cred"), true, "key")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	out, err = x.d.AddCredential([]byte("login-only"), "key 2")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	notices, err := y.e.SyncAccount(n.ctx)
	noErr(t, err)
	if len(notices) != 2 || notices[0].Type != logs.TypeAddAuthority || notices[1].Type != logs.TypeAddCredential {
		t.Fatalf("notices %+v", notices)
	}
	for _, nt := range notices {
		if len(nt.Signers) != 1 || nt.Signers[0] != x.d.Authority() {
			t.Fatalf("notice without its signing authority: %+v", nt)
		}
	}
}

// TestRule_G5_MinVersion: objects below the minimum version are rejected (logs.ErrUnsupportedVersion); a client
// never lowers its min_version (CS-1): a handover or stored state demanding a newer version than the client supports
// is refused; hiding an entry the client saw (as a set-min-version would be hidden) is a rollback. A v1 client can
// never accept a set-min-version above 1, so the hidden entry here is another entry type.
func TestRule_G5_MinVersion(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	n.srv.Add(harness.Downgrade(accountSel(y.d), 0))
	before := y.e.State()
	_, err := y.e.SyncAccount(n.ctx)
	wantAny(t, "downgrade", err, logs.ErrUnsupportedVersion)
	unchanged(t, "downgrade", before, y.e.State())
	n.srv.Reset()
	out, err := x.d.AddCredential([]byte("c"), "c")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	_, err = y.e.SyncAccount(n.ctx)
	noErr(t, err)
	n.srv.Add(harness.Drop(accountSel(y.d), func(_ int, b []byte) bool {
		e, err := logs.Decode(b)
		return err == nil && e.Seq == y.d.Log().Head().Seq
	}))
	_, err = y.e.SyncAccount(n.ctx)
	wantAny(t, "hidden entry", err, sync.ErrRollback, logs.ErrRollback)
	n.srv.Reset()
	h, err := sync.DecodeHandover(x.e.Handover())
	noErr(t, err)
	h.MinVersion = logs.Version + 1
	_, err = y.e.MergeHandover(n.ctx, h.Encode())
	wantAny(t, "handover", err, logs.ErrUnsupportedVersion)
	st := y.e.State()
	st.MinVersion = logs.Version + 1
	sealed, err := sync.SealState(bytes.Repeat([]byte{0x17}, 32), st)
	noErr(t, err)
	noErr(t, y.store.Save(sync.StateFile, sealed))
	_, err = sync.Open(sync.Config{Transport: y.transport(), Store: y.store, StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: y.d, Holder: y.d.Authority(), Server: origin, Now: func() uint64 { return n.clock }})
	wantAny(t, "stored state", err, logs.ErrUnsupportedVersion)
}

// edL is the order of the Ed25519 group, little-endian.
var edL = [32]byte{0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}

// nonCanonicalS returns the hybrid signature with S + L in its Ed25519 part (same value mod L).
func nonCanonicalS(t testing.TB, s *crypto.Signature) *crypto.Signature {
	var w struct {
		G  uint64 `cbor:"g"`
		Ed []byte `cbor:"ed"`
		ML []byte `cbor:"ml"`
	}
	noErr(t, cbor.Unmarshal(s.Bytes(), &w))
	sig := bytes.Clone(w.Ed)
	carry := 0
	for i := range 32 {
		v := int(sig[32+i]) + int(edL[i]) + carry
		sig[32+i], carry = byte(v), v>>8
	}
	w.Ed = sig
	out, err := crypto.ParseSignature(encode(t, w))
	noErr(t, err)
	return out
}

// TestRule_A5_StrictEd25519: a bundle with a small-order Ed25519 key in a served entry is rejected at decoding
// (logs.ErrMalformed; core/logs drops the crypto.ErrPublicKey cause, see the report), and a signature with a
// non-canonical S is rejected (logs.ErrSignature wrapping crypto.ErrSignature).
func TestRule_A5_StrictEd25519(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	prf, id := bytes.Repeat([]byte{3}, 32), logs.NewID()
	pk, err := crypto.DeriveAuthorityKeysOf(testGen(), prf, id[:])
	noErr(t, err)
	out, err := x.d.AddPasskey(prf, id, []byte("cred"), true, "key")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	smallOrder := append([]byte{1}, make([]byte, 31)...) // the identity point
	if _, err := crypto.ParseBundle(bytes.ReplaceAll(pk.Bundle().Bytes(), pk.Bundle().Ed25519PublicKey(), smallOrder)); !errors.Is(err, crypto.ErrPublicKey) {
		t.Fatalf("small-order bundle: %v", err)
	}
	n.srv.Add(harness.SubstituteKey(accountSel(y.d), pk.Bundle().Ed25519PublicKey(), smallOrder))
	before := y.e.State()
	_, err = y.e.SyncAccount(n.ctx)
	wantAny(t, "small-order key", err, logs.ErrMalformed)
	unchanged(t, "small-order key", before, y.e.State())
	n.srv.Reset()
	n.srv.Add(harness.ReSign(accountSel(y.d), -1, func(e *logs.Entry) *logs.Entry {
		sigs := append([]logs.SignerSig(nil), e.Sigs...)
		sigs[0].Sig = logs.Sig{S: nonCanonicalS(t, sigs[0].Sig.S)}
		return e.WithSigs(sigs)
	}))
	_, err = y.e.SyncAccount(n.ctx)
	wantAny(t, "non-canonical S", err, logs.ErrSignature)
	if !errors.Is(err, crypto.ErrSignature) {
		t.Fatalf("cause lost: %v", err)
	}
	unchanged(t, "non-canonical S", before, y.e.State())
}

// TestRule_BV4_NonCanonicalX25519: a bundle in a served entry whose X25519 key has bit 255 set (the same key under a
// second encoding, so a second kid) is rejected at decoding like the small-order Ed25519 key of
// TestRule_A5_StrictEd25519 (logs.ErrMalformed), and the state does not change.
func TestRule_BV4_NonCanonicalX25519(t *testing.T) {
	if testGen() != crypto.Generation {
		t.Skip("BV-4 X25519 belongs to generation 1; the test generation's KEM has no X25519 part (28 CM-17)")
	}
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	prf, id := bytes.Repeat([]byte{4}, 32), logs.NewID()
	pk, err := crypto.DeriveAuthorityKeys(prf, id[:])
	noErr(t, err)
	out, err := x.d.AddPasskey(prf, id, []byte("cred"), true, "key")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	kem := pk.Bundle().KEMPublicKey()
	twin := bytes.Clone(kem)
	twin[len(twin)-1] |= 0x80
	if _, err := crypto.ParseBundle(bytes.ReplaceAll(pk.Bundle().Bytes(), kem, twin)); !errors.Is(err, crypto.ErrPublicKey) {
		t.Fatalf("non-canonical bundle: %v", err)
	}
	n.srv.Add(harness.SubstituteKey(accountSel(y.d), kem, twin))
	before := y.e.State()
	_, err = y.e.SyncAccount(n.ctx)
	wantAny(t, "non-canonical x25519", err, logs.ErrMalformed)
	unchanged(t, "non-canonical x25519", before, y.e.State())
}

// TestRule_A12_NonNFC: signed text is never normalised. An entry whose type the server rewrites to a non-NFC string
// is rejected; an item that a writer signed with a non-NFC title (only possible by bypassing core/items) is accepted
// as a revision (HD-5 needs IT-1…IT-6) but shown as unsupported (items.ErrUnknownFormat, IT-10, IT-13).
func TestRule_A12_NonNFC(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	out, err := x.d.AddCredential([]byte("c"), "c")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	n.srv.Add(harness.ChangeParam(accountSel(y.d), []string{"type"}, "add-credentiaĺ"))
	before := y.e.State()
	_, err = y.e.SyncAccount(n.ctx)
	// The rewrite also hits the phone's own last entry, which the server serves back first: a fork (FR-4).
	wantAny(t, "entry type", err, logs.ErrMalformed, logs.ErrSignature, logs.ErrUnauthorised, logs.ErrFork)
	unchanged(t, "entry type", before, y.e.State())
	n.srv.Reset()
	item := logs.NewID()
	s := forgeRevision(t, x, item, map[string]any{"type": "login", "title": "Café"})
	st, err := x.e.NextHead(x.vault, x.d.Identity(), []*items.Sealed{s})
	noErr(t, err)
	_, err = x.e.WriteHead(n.ctx, x.vault, st, []*items.Sealed{s})
	noErr(t, err)
	noErr(t, y.sync())
	rev, err := y.e.Open(y.vault, item)
	noErr(t, err)
	if _, err := rev.Plain(); !errors.Is(err, items.ErrUnknownFormat) {
		t.Fatalf("non-NFC plaintext: %v", err)
	}
}

// forgeRevision seals a plaintext map without the item-schema checks of core/items (a writer that bypasses them).
func forgeRevision(t *testing.T, x *device, item logs.ID, plain map[string]any) *items.Sealed {
	t.Helper()
	pos, epoch := x.e.Position(x.vault)
	tk, err := x.e.Keys().TK(items.ID(x.vault), epoch)
	noErr(t, err)
	h := items.Header{V: 1, Vault: items.ID(x.vault), Item: items.ID(item), Epoch: epoch, IKKid: itemsRandomID(),
		VaultLog: pos, Author: x.e.Author()}
	ik := itemsRandomKey()
	pt, err := items.Pad(encode(t, plain))
	noErr(t, err)
	wrapped, err := crypto.Wrap(tk, "ik", encode(t, itemsIKAD{Vault: h.Vault, Item: h.Item, Rev: h.Rev, Epoch: h.Epoch,
		IKKid: h.IKKid}), ik)
	noErr(t, err)
	body, err := crypto.CAEADSeal(ik, "item", encode(t, h), pt)
	noErr(t, err)
	bl := itemsBlob{Header: h, WrappedIK: wrapped, Body: body}
	bl.sign(t, x.d.Identity())
	b := itemsEnc(t, bl)
	return &items.Sealed{Header: h, Hash: items.Hash(crypto.Hash(b)), Bytes: b}
}

// TestSync_GossipCrossCheck (07 §7, XC-2…XC-4): the server shows two devices of one account diverging head chains.
// While it withholds the other device's gossip, the device reports it unseen after a week; once the gossip gets
// through, the same head position with another hash is a fork alarm, and a higher position the server does not
// serve is a rollback alarm.
func TestSync_GossipCrossCheck(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("both see this"))
	noErr(t, y.sync())
	branch := n.back.Clone()
	n.srv.Add(harness.Fork([]string{"phone"}, branch))
	x.write(logs.NewID(), loginItem("main branch"))
	y.write(logs.NewID(), loginItem("forked branch"))
	ak, ep := x.d.AK(), x.d.Log().Epoch().Epoch
	_, err := x.e.PublishGossip(n.ctx, ak, ep)
	noErr(t, err)
	noErr(t, y.e.CheckGossip(n.ctx, ak, ep)) // the server withholds x's gossip
	n.clock += sync.UnseenAfter
	if u := y.e.Unseen(); len(u) != 1 || u[0] != x.d.Authority() {
		t.Fatalf("unseen %v", u)
	}
	n.srv.Add(harness.Mutation{Name: "gossip-through", Sel: harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetGossip},
		Route: func(_ harness.Call, account logs.ID) sync.Transport { return n.back.Session(account) }})
	before := y.e.State()
	wantAny(t, "fork", y.e.CheckGossip(n.ctx, ak, ep), sync.ErrFork)
	unchanged(t, "fork", before, y.e.State())
	// x moves on; on the branch y cannot reach x's head: rollback alarm.
	x.write(logs.NewID(), loginItem("main again"))
	_, err = x.e.PublishGossip(n.ctx, ak, ep)
	noErr(t, err)
	wantAny(t, "rollback", y.e.CheckGossip(n.ctx, ak, ep), sync.ErrRollback, sync.ErrFork)
}

// TestSync_PairingMITM (C2 end to end): the server substitutes the new device's upload or the existing device's
// response in the rendezvous; both MACs fail (account.ErrPairing) and nothing is accepted.
func TestSync_PairingMITM(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	acct := n.acct(x.d)
	other, err := account.StartPairing(acct, logsOpts("attacker"))
	noErr(t, err)
	ou, omac := other.Upload()
	forged := encode(t, map[string][]byte{"msg": ou, "mac": omac})
	nd, err := account.StartPairing(acct, logsOpts("tablet"))
	noErr(t, err)
	tr := n.srv.Client("tablet", acct)
	noErr(t, x.e.OpenPairingWindow(n.ctx))
	_, err = sync.StartPairing(n.ctx, tr, nd, acct)
	noErr(t, err)
	n.srv.Add(harness.Pairing(harness.Sel{Clients: []string{"laptop"}, Op: harness.OpGetPairingRequest},
		func([]byte) []byte { return forged }))
	err = x.e.ApprovePairing(n.ctx, x.d, nd.Code(), func(*account.PairingRequest) bool { return true })
	wantAny(t, "substituted upload", err, account.ErrPairing)
	n.srv.Reset()
	// A fresh pairing: the response is replaced by one for another device.
	nd, err = account.StartPairing(acct, logsOpts("tablet"))
	noErr(t, err)
	noErr(t, x.e.OpenPairingWindow(n.ctx))
	poll, err := sync.StartPairing(n.ctx, tr, nd, acct)
	noErr(t, err)
	noErr(t, x.e.ApprovePairing(n.ctx, x.d, nd.Code(), func(*account.PairingRequest) bool { return true }))
	n.srv.Add(harness.Pairing(harness.Sel{Clients: []string{"tablet"}, Op: harness.OpTakePairingResponse},
		func(b []byte) []byte {
			var m map[string]any
			noErr(t, cbor.Unmarshal(b, &m))
			env := bytes.Clone(m["env"].([]byte))
			env[len(env)/2] ^= 1
			m["env"] = env
			return encode(t, m)
		}))
	_, _, err = sync.FinishPairing(n.ctx, tr, nd, acct, poll)
	wantAny(t, "substituted response", err, account.ErrPairing)
}

// rollbackEndToEnd is the end-to-end part of R9/R14 through core/sync: the server presents an older account log
// (logs.ErrRollback and sync.ErrRollback), an older head chain (sync.ErrRollback) and withholds a blob
// (sync.ErrMissing); each time the device keeps its state.
func rollbackEndToEnd(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("a"))
	out, err := x.d.AddCredential([]byte("c"), "c")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	noErr(t, y.sync())
	for name, c := range map[string]struct {
		m    []harness.Mutation
		want []error
	}{
		"older-account-log": {[]harness.Mutation{harness.Rollback(harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetLog,
			Kind: logs.KindAccount}, n.back, 2)}, []error{logs.ErrRollback, sync.ErrRollback}},
		"older-head": {[]harness.Mutation{harness.Rollback(harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetHeads},
			n.back, 4)}, []error{sync.ErrRollback, items.ErrRollback}},
		"withheld-blob": {[]harness.Mutation{harness.DropAll(harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetBlobs})},
			[]error{sync.ErrMissing, items.ErrMissing}},
	} {
		n.srv.Reset()
		n.srv.Add(c.m...)
		before := y.e.State()
		if name == "withheld-blob" {
			y.reopen() // a restarted device must fetch the blobs of its accepted head again (HD-7)
			before = y.e.State()
		}
		err := y.sync()
		for _, w := range c.want {
			if !errors.Is(err, w) {
				t.Fatalf("%s: got %v, want %v", name, err, w)
			}
		}
		unchanged(t, name, before, y.e.State())
	}
}

// TestSync_RotationAdoption (OI-31, 05 §6 step 7, AK-3, AK-4): a device that was online while another device
// rotated adopts the rotation on its next sync and keeps reading and writing; a device paired after the rotation
// reads items written before it through the ak-prev chain. A server that withholds or alters the rotate's envelope
// for the phone gets nothing adopted (logs.ErrEnvelope), and the phone's persisted state stays as it was.
func TestSync_RotationAdoption(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	old, cur := logs.NewID(), logs.NewID()
	x.write(old, loginItem("before the rotation"))
	x.write(cur, loginItem("v1"))
	noErr(t, y.sync())
	noErr(t, x.e.SyncVaultLog(n.ctx, x.vault))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	_, err = x.e.LoadKeyring(n.ctx, x.d)
	noErr(t, err)
	x.write(cur, loginItem("v2 after the rotation")) // also anchors the personal vault (HD-8)

	kid := y.d.Kid()
	envelopesFor := func(edit func(e *sync.Envelope) bool) harness.Mutation {
		return harness.Mutation{Name: "rotate-envelope", Sel: harness.Sel{Clients: []string{"phone"},
			Op: harness.OpGetEnvelopes}, Edit: func(_ harness.Call, p *harness.Payload) {
			var keep []sync.Envelope
			for _, e := range p.Envelopes {
				if !bytes.Equal(e.Recipient, kid[:]) || edit(&e) {
					keep = append(keep, e)
				}
			}
			p.Envelopes = keep
		}}
	}
	for name, m := range map[string]harness.Mutation{
		"withheld": envelopesFor(func(*sync.Envelope) bool { return false }),
		"altered": envelopesFor(func(e *sync.Envelope) bool {
			e.Payload = bytes.Clone(e.Payload)
			e.Payload[len(e.Payload)/2] ^= 1
			return true
		}),
	} {
		n.srv.Reset()
		n.srv.Add(m)
		before := y.e.State()
		wantAny(t, name, y.sync(), logs.ErrEnvelope)
		unchanged(t, name, before, y.e.State())
		if y.d.AKCurrent() {
			t.Fatalf("%s: rotation adopted", name)
		}
	}
	n.srv.Reset()
	noErr(t, y.sync())
	if !y.d.AKCurrent() || y.d.AKEpoch() != 1 {
		t.Fatal("phone did not adopt the rotation")
	}
	for item, want := range map[logs.ID]string{old: "before the rotation", cur: "v2 after the rotation"} {
		if got := titleOf(t, y, item); got != want {
			t.Fatalf("phone reads %q, want %q", got, want)
		}
	}
	y.write(cur, loginItem("v3 by the phone"))
	noErr(t, x.sync())
	if got := titleOf(t, x, cur); got != "v3 by the phone" {
		t.Fatalf("laptop reads %q", got)
	}

	z := x.pair("tablet") // holds only AK_1; LoadKeyring walked the ak-prev chain
	if got := titleOf(t, z, old); got != "before the rotation" {
		t.Fatalf("tablet reads %q", got)
	}
}

// titleOf returns the title of the accepted revision of an item in a device's personal vault.
func titleOf(t testing.TB, x *device, item logs.ID) string {
	t.Helper()
	noErr(t, x.sync())
	rev, err := x.e.Open(x.vault, item)
	noErr(t, err)
	p, err := rev.Plain()
	noErr(t, err)
	return p.Title
}

// TestRule_PR10_ShownRequest (05 PR-9, PR-10): an app approves a pairing in two steps. The request it showed is the
// one it completes: the server cannot swap in another device between the steps (nothing is fetched again), and a
// scanned QR payload that is not exactly a pairing QR (a recovery code of the same format, another prefix) is refused
// before anything is asked of the server.
func TestRule_PR10_ShownRequest(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	acct := n.acct(x.d)
	tr := n.srv.Client("tablet", acct)
	nd, err := account.StartPairing(acct, logsOpts("tablet"))
	noErr(t, err)
	noErr(t, x.e.OpenPairingWindow(n.ctx))
	poll, err := sync.StartPairing(n.ctx, tr, nd, acct)
	noErr(t, err)
	fetches := func() int {
		c := 0
		for _, call := range n.srv.Calls() {
			if call.Op == harness.OpGetPairingRequest {
				c++
			}
		}
		return c
	}
	// Scanned payloads that are no pairing QR: refused before any request.
	for _, p := range []string{nd.Code(), "SYMBOLON:CONFIRM:" + nd.Code(), account.PairingQRPrefix + strings.ToLower(nd.Code())} {
		if _, err := account.PairingCodeFromQR(p); !errors.Is(err, account.ErrPairing) {
			t.Fatalf("%q: %v", p, err)
		}
	}
	if fetches() != 0 {
		t.Fatal("a refused payload reached the server")
	}
	qr, err := account.PairingQR(nd.Code())
	noErr(t, err)
	code, err := account.PairingCodeFromQR(qr)
	noErr(t, err)
	req, err := x.e.ReceivePairing(n.ctx, x.d, code)
	noErr(t, err)
	// From now on the server serves an intruder's upload under the pairing id (with a valid mac under its own code,
	// which the shown code does not verify): the approval does not fetch it.
	intruder, err := account.StartPairing(acct, logsOpts("intruder"))
	noErr(t, err)
	u, mac := intruder.Upload()
	n.srv.Add(harness.Serve(harness.Sel{Op: harness.OpGetPairingRequest},
		[][]byte{encode(t, struct {
			Msg []byte `cbor:"msg"`
			MAC []byte `cbor:"mac"`
		}{u, mac})}))
	// The same code a second time on the laptop gets nothing: used once (PR-5).
	_, err = x.e.ReceivePairing(n.ctx, x.d, code)
	want(t, err, account.ErrPairing)
	noErr(t, x.e.CompletePairing(n.ctx, x.d, req))
	if fetches() != 2 { // the two receives only
		t.Fatalf("%d fetches of the request", fetches())
	}
	d, _, err := sync.FinishPairing(n.ctx, tr, nd, acct, poll)
	noErr(t, err)
	if d.Authority() != nd.Authority() || d.Authority() == intruder.Authority() {
		t.Fatal("another device was added")
	}
}
