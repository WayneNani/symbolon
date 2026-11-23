package harness_test

// SSH keys in a shared vault (spec/09). A member with write access is an adversary that holds the vault key: it can
// put any key data, public key field and rules into an ssh-key item. It already has the key it wrote, so the goal is
// not secrecy but that a reader's client (and its agent) can neither be stalled by the key data nor be made to
// present one identity and sign with another (SA-3, SA-5).

import (
	"encoding/binary"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// writePlain writes one item into vault as x.
func writePlain(t *testing.T, x *device, vault, item logs.ID, plain *items.Plain) {
	t.Helper()
	_, err := x.e.SyncVault(x.n.ctx, vault)
	noErr(t, err)
	pos, epoch := x.e.Position(vault)
	tk, err := x.e.Keys().TK(items.ID(vault), epoch)
	noErr(t, err)
	s, err := items.Seal(x.e.VaultState(vault).NextRevisionKey(items.ID(item)), tk, x.d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()}, plain)
	noErr(t, err)
	st, err := x.e.NextHead(vault, x.d.Identity(), []*items.Sealed{s})
	noErr(t, err)
	_, err = x.e.WriteHead(x.n.ctx, vault, st, []*items.Sealed{s})
	noErr(t, err)
}

// sshItemsOf returns the ssh-key items of a vault as x reads them, by title.
func sshItemsOf(t *testing.T, x *device, vault logs.ID) map[string]*items.Plain {
	t.Helper()
	_, err := x.e.LoadVaultKeys(x.n.ctx, x.d, vault)
	noErr(t, err)
	_, err = x.e.SyncVault(x.n.ctx, vault)
	noErr(t, err)
	out := map[string]*items.Plain{}
	for _, tr := range x.e.VaultState(vault).Triples() {
		rev, err := x.e.Open(vault, logs.ID(tr.Item))
		noErr(t, err)
		p, err := rev.Plain()
		noErr(t, err)
		if p.Type == items.TypeSSHKey {
			out[p.Title] = p
		}
	}
	return out
}

func sshStr(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

// hostileOpenSSH builds an openssh-key-v1 key (PROTOCOL.key) from its parts.
func hostileOpenSSH(cipher, kdf string, opts, pub, priv []byte) string {
	b := []byte("openssh-key-v1\x00")
	b = sshStr(b, []byte(cipher))
	b = sshStr(b, []byte(kdf))
	b = sshStr(b, opts)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = sshStr(b, pub)
	b = sshStr(b, priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b}))
}

func edBlob(pub []byte) []byte { return sshStr(sshStr(nil, []byte("ssh-ed25519")), pub) }

// readStr reads one SSH string.
func readStr(b []byte) ([]byte, []byte) {
	n := binary.BigEndian.Uint32(b)
	return b[4 : 4+n], b[4+n:]
}

// edParts returns the public key and the 64-byte private value (seed and public half) of an unencrypted OpenSSH
// Ed25519 key text.
func edParts(text string) (pub, priv []byte) {
	block, _ := pem.Decode([]byte(text))
	b := block.Bytes[len("openssh-key-v1\x00"):]
	for range 3 { // cipher, kdf, kdf options
		_, b = readStr(b)
	}
	b = b[4:]         // number of keys
	_, b = readStr(b) // public key blob
	sec, _ := readStr(b)
	sec = sec[8:] // check words
	_, sec = readStr(sec)
	pub, sec = readStr(sec)
	priv, _ = readStr(sec)
	return pub, priv
}

// edWithHalf returns an unencrypted OpenSSH Ed25519 key with the seed of key whose stored public half is half.
func edWithHalf(key *crypto.SSHKey, half []byte) string {
	realPub, real := edParts(key.MarshalOpenSSH("", nil))
	seed := real[:32]
	priv := binary.BigEndian.AppendUint32(nil, 7)
	priv = binary.BigEndian.AppendUint32(priv, 7)
	priv = sshStr(priv, []byte("ssh-ed25519"))
	priv = sshStr(priv, half)
	priv = sshStr(priv, append(append([]byte{}, seed...), half...))
	priv = sshStr(priv, []byte("victim@example.org"))
	for i := byte(1); len(priv)%8 != 0; i++ {
		priv = append(priv, i)
	}
	return hostileOpenSSH("none", "none", nil, edBlob(realPub), priv)
}

func sshItem(title string, fields ...items.Field) *items.Plain {
	return &items.Plain{Type: items.TypeSSHKey, Title: title, Fields: fields}
}

// TestRule_SA3_HostileWriterKey: bob, a writer of alice's shared vault, stores ssh-key items with hostile key data.
// alice's client parses each one within the limits and refuses it with the error of exactly the check that applies:
// bcrypt rounds above 1024 (no bcrypt run), key data above 16 KiB, RSA above 8192 bits, an Ed25519 key whose stored
// public half belongs to another key (one identity presented, another used to sign), and a public key field of
// another key (SA-5). A well-formed key of bob loads.
func TestRule_SA3_HostileWriterKey(t *testing.T) {
	f := newFamily(t)
	alice := f.alice
	bob := f.join(t, "bob", alice, alice)
	vault := shareWith(t, alice, logs.RoleWrite, bob)
	mustRead(t, bob, vault, 1)

	good, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	victim, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	otherHalf, _ := edParts(victim.MarshalOpenSSH("", nil))
	rounds := binary.BigEndian.AppendUint32(sshStr(nil, []byte("0123456789abcdef")), crypto.MaxSSHBcryptRounds+1)
	big, err := os.ReadFile(filepath.Join("..", "..", "core", "crypto", "testdata", "ssh", "rsa8320-pkcs1.pem"))
	noErr(t, err)
	priv := func(v string) items.Field { return items.Field{Kind: items.KindSSHPrivateKey, Value: v} }
	cases := []struct {
		title string
		plain *items.Plain
		want  error
	}{
		{"bcrypt rounds", sshItem("bcrypt rounds", priv(hostileOpenSSH("aes256-ctr", "bcrypt", rounds,
			edBlob(otherHalf), make([]byte, 64))), items.Field{Kind: items.KindPassphrase, Value: "pw"}), crypto.ErrSSHKeyLimit},
		{"key size", sshItem("key size", priv(good.MarshalOpenSSH("", nil)+strings.Repeat("\n", crypto.MaxSSHKeyData))),
			crypto.ErrSSHKeyLimit},
		{"rsa size", sshItem("rsa size", priv(strings.TrimRight(string(big), "\n"))), crypto.ErrSSHKeyLimit},
		{"ed25519 half", sshItem("ed25519 half", priv(edWithHalf(good, otherHalf))), crypto.ErrSSHKey},
		{"public field", sshItem("public field", priv(good.MarshalOpenSSH("", nil)),
			items.Field{Kind: items.KindSSHPublicKey, Value: victim.AuthorizedKey("victim@example.org")}), items.ErrSSHPublicKey},
	}
	for _, c := range cases {
		writePlain(t, bob, vault, logs.NewID(), c.plain)
	}
	writePlain(t, bob, vault, logs.NewID(), sshItem("good", priv(good.MarshalOpenSSH("", nil)),
		items.Field{Kind: items.KindSSHPublicKey, Value: good.AuthorizedKey("bob@example.org")}))

	got := sshItemsOf(t, alice, vault)
	for _, c := range cases {
		_, err := got[c.title].SSHKey()
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.title, err, c.want)
		}
	}
	k, err := got["good"].SSHKey()
	noErr(t, err)
	if k.Key.Fingerprint() != good.Fingerprint() || k.Comment != "bob@example.org" {
		t.Fatalf("good key: %s %q", k.Key.Fingerprint(), k.Comment)
	}
}

// TestRule_SA6_WithheldRules (SA-6, S7): alice tightens the rules of a shared ssh-key item (confirmation, one
// destination); the server withholds the new revision from bob. bob's client then uses the older revision: the
// policy never exceeds bob's own device settings (with the strict defaults: confirmation, no forwarding, no
// namespace), but a laxer device setting is not tightened until bob sees the revision (documented limit). Once
// bob has seen it, the server cannot serve the older revision again (rollback).
func TestRule_SA6_WithheldRules(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	vault := shareWith(t, alice, logs.RoleRead, bob)
	key, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	host, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	item := logs.NewID()
	plain := sshItem("deploy", items.Field{Kind: items.KindSSHPrivateKey, Value: key.MarshalOpenSSH("", nil)})
	writePlain(t, alice, vault, item, plain)
	if _, ok := sshItemsOf(t, bob, vault)["deploy"]; !ok {
		t.Fatal("bob does not see the key")
	}
	seen := n.back.Writes()
	strict := *plain
	strict.SSH = &items.SSHRules{Confirm: true, Hosts: []items.SSHHostRule{{Key: host.PublicBlob()}}}
	writePlain(t, alice, vault, item, &strict)

	policies := func() (sshagent.Policy, sshagent.Policy) {
		k, err := sshItemsOf(t, bob, vault)["deploy"].SSHKey()
		noErr(t, err)
		lax := sshagent.Local{NoConfirm: true, Forwarding: true, Namespaces: []string{"git"}}
		return sshagent.Effective(sshagent.Local{}, k.Rules), sshagent.Effective(lax, k.Rules)
	}
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"bob"}}, n.back, n.back.Writes()-seen))
	def, lax := policies()
	if !def.Confirm || def.Forwarding || def.SHA1 || len(def.Namespaces) != 0 || def.Restricted {
		t.Fatalf("withheld revision, strict defaults: %+v", def)
	}
	if lax.Confirm || lax.Restricted {
		t.Fatalf("withheld revision, lax device: %+v (the tightening cannot apply before bob sees it)", lax)
	}
	n.srv.Reset()
	def, lax = policies()
	if !def.Confirm || !def.Restricted || !lax.Confirm || !lax.Restricted || !lax.Forwarding {
		t.Fatalf("delivered revision: %+v %+v", def, lax)
	}
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetHeads}, n.back, n.back.Writes()-seen))
	_, err = bob.e.SyncVault(n.ctx, vault)
	wantAny(t, "older revision after the stricter one", err, sync.ErrRollback, items.ErrRollback)
}

// TestRule_SA17_WithheldRevocation (SA-17, SA-19, HD-9): alice revokes bob from a vault with an ssh-key item.
// While the server withholds the revocation, bob's key keeps working (documented limit: only rotating the key
// helps). Once bob's client sees it, his validated vault log gives him no role and the CLI drops the key; an honest
// server refuses him (sync.ErrForbidden), which locks the CLI agent.
func TestRule_SA17_WithheldRevocation(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	vault := shareWith(t, alice, logs.RoleRead, bob)
	key, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	writePlain(t, alice, vault, logs.NewID(), sshItem("deploy", items.Field{Kind: items.KindSSHPrivateKey,
		Value: key.MarshalOpenSSH("", nil)}))
	if _, ok := sshItemsOf(t, bob, vault)["deploy"]; !ok {
		t.Fatal("bob does not see the key")
	}
	seen := n.back.Writes()
	_, err = alice.e.Revoke(n.ctx, alice.d, vault, []logs.ID{acctOf(bob)})
	noErr(t, err)
	n.back.SetRole(vault, acctOf(bob), memserver.RoleRead) // the server keeps serving bob
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"bob"}}, n.back, n.back.Writes()-seen))
	k, err := sshItemsOf(t, bob, vault)["deploy"].SSHKey()
	noErr(t, err)
	if k.Key.Fingerprint() != key.Fingerprint() {
		t.Fatal("withheld revocation: other key")
	}
	// Delivered: the validated vault log shows that bob holds no role; the CLI drops the key at that sync (and an
	// honest server refuses him: sync.ErrForbidden, which locks the CLI agent).
	n.srv.Reset()
	noErr(t, bob.e.SyncVaultLog(n.ctx, vault))
	vl := bob.e.VaultLog(vault)
	if r, err := vl.RoleAt(acctOf(bob), vl.Head()); err == nil && r != logs.RoleNone {
		t.Fatalf("bob still holds %v after the revocation", r)
	}
	n.back.SetRole(vault, acctOf(bob), "") // removed from the access mirror
	wantAny(t, "honest server", bob.e.SyncVaultLog(n.ctx, vault), sync.ErrForbidden)
}
