package machine_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
)

func TestFingerprint(t *testing.T) {
	kid := crypto.GenerateAuthorityKeys().Kid()
	fp := crypto.Fingerprint(kid)
	plain := strings.ReplaceAll(fp, "-", "")
	cases := []struct {
		name, in string
		target   error
	}{
		{"canonical", fp, nil},
		{"lowercase without hyphens", strings.ToLower(plain), nil},
		{"spaces", strings.ReplaceAll(fp, "-", " "), nil},
		{"invalid symbol", "U" + plain[1:], machine.ErrFingerprint},
		{"too short", plain[:27], machine.ErrFingerprint},
		{"too long", plain + "0", machine.ErrFingerprint},
		{"empty", "", machine.ErrFingerprint},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := machine.MatchFingerprint(c.in, kid)
			if c.target == nil {
				ok(t, err)
				return
			}
			want(t, err, c.target)
		})
	}
	n, err := machine.NormalizeFingerprint("ilo0-0000-0000-0000-0000-0000-0000")
	ok(t, err)
	if n != "1100-0000-0000-0000-0000-0000-0000" {
		t.Fatalf("aliases: %s", n)
	}
	want(t, machine.MatchFingerprint(crypto.Fingerprint(crypto.Kid{9}), kid), machine.ErrTrust)
}

func TestNames(t *testing.T) {
	for _, n := range []string{"prod", "web-01", "äöü", strings.Repeat("a", machine.MaxName)} {
		ok(t, machine.CheckName(n))
	}
	for _, n := range []string{"", strings.Repeat("a", machine.MaxName+1), "é", "a b", "a/b", "a@3", "a\x7f",
		"a\tb"} {
		want(t, machine.CheckName(n), machine.ErrInvalid)
	}
}

func TestRequestLine(t *testing.T) {
	keys := crypto.GenerateAuthorityKeys()
	r := &machine.Request{Machine: logs.NewID(), Name: "web-01", Bundle: keys.Bundle()}
	got, err := machine.DecodeRequest("  " + r.Encode() + "\n")
	ok(t, err)
	if got.Machine != r.Machine || got.Name != r.Name || !got.Bundle.Equal(r.Bundle) {
		t.Fatal("request round trip")
	}
	enc := func(v any) string {
		b, err := cbor.Marshal(v)
		ok(t, err)
		return machine.RequestPrefix + base64.RawURLEncoding.EncodeToString(b)
	}
	type wire struct {
		V       uint64   `cbor:"v"`
		Machine logs.ID  `cbor:"machine"`
		Name    string   `cbor:"name"`
		Bundle  logs.Key `cbor:"bundle"`
	}
	bad := []string{
		"symbolon-grant:" + strings.TrimPrefix(r.Encode(), machine.RequestPrefix),
		machine.RequestPrefix + strings.Repeat("A", 11000),
		machine.RequestPrefix + "!!!",
		machine.RequestPrefix + base64.RawURLEncoding.EncodeToString([]byte{0xff}),
		enc(wire{V: 2, Machine: r.Machine, Name: "x", Bundle: logs.KeyOf(r.Bundle)}),
		enc(wire{V: 1, Machine: r.Machine, Name: "a b", Bundle: logs.KeyOf(r.Bundle)}),
	}
	for i, line := range bad {
		if _, err := machine.DecodeRequest(line); err != machine.ErrMalformed {
			t.Fatalf("case %d: %v", i, err)
		}
	}
}

func TestGrantLine(t *testing.T) {
	g := &machine.Grant{Name: "prod", Vault: logs.NewID(), Entry: logs.Hash{1}, Envelope: []byte{1, 2, 3}}
	got, err := machine.DecodeGrant(g.Encode())
	ok(t, err)
	if got.Name != g.Name || got.Vault != g.Vault || got.Entry != g.Entry || !bytes.Equal(got.Envelope, g.Envelope) {
		t.Fatal("grant round trip")
	}
	type wire struct {
		V        uint64    `cbor:"v"`
		Name     string    `cbor:"name"`
		Vault    logs.ID   `cbor:"vault"`
		Entry    logs.Hash `cbor:"entry"`
		Envelope []byte    `cbor:"envelope"`
	}
	enc := func(w wire) string {
		b, err := cbor.Marshal(w)
		ok(t, err)
		return machine.GrantPrefix + base64.RawURLEncoding.EncodeToString(b)
	}
	bad := []string{
		"",
		machine.GrantPrefix + "%%",
		machine.GrantPrefix + base64.RawURLEncoding.EncodeToString([]byte{0x01}),
		enc(wire{V: 2, Name: "a", Envelope: []byte{1}}),
		enc(wire{V: 1, Name: "", Envelope: []byte{1}}),
		enc(wire{V: 1, Name: "a", Envelope: []byte{}}),
	}
	for i, line := range bad {
		if _, err := machine.DecodeGrant(line); err != machine.ErrMalformed {
			t.Fatalf("case %d: %v", i, err)
		}
	}
}

func TestSecrets(t *testing.T) {
	id := logs.NewID()
	p := &items.Plain{Type: items.TypeLogin, Title: "db", Fields: []items.Field{
		{Kind: items.KindUsername, Value: "admin"}, {Kind: items.KindPassword, Value: "pw"},
		{Kind: items.KindText, Label: "host", Value: "db-01"}}}
	s, found := machine.FromPlain(id, p)
	if !found || s.Name != "db" || s.Item != id {
		t.Fatal("FromPlain")
	}
	if v, _ := s.Value(); v != "pw" {
		t.Fatal("value by kind")
	}
	if f, _ := s.Field("host"); f.Value != "db-01" {
		t.Fatal("field by label")
	}
	if f, _ := s.Field(items.KindUsername); f.Value != "admin" {
		t.Fatal("field by kind")
	}
	if _, found := s.Field("missing"); found {
		t.Fatal("missing field found")
	}
	s.Fields = append(s.Fields, machine.Field{Kind: items.KindText, Label: machine.ValueLabel, Value: "explicit"})
	if v, _ := s.Value(); v != "explicit" {
		t.Fatal("value by label")
	}
	if v, _ := (machine.Secret{Fields: []machine.Field{{Kind: items.KindText, Value: "first"}}}).Value(); v != "first" {
		t.Fatal("value fallback")
	}
	if _, found := (machine.Secret{}).Value(); found {
		t.Fatal("value of an empty secret")
	}
	if _, found := machine.FromPlain(id, &items.Plain{Type: items.TypeTombstone}); found {
		t.Fatal("tombstone")
	}
	if _, found := machine.FromPlain(id, &items.Plain{Type: items.TypeAPIKey, Title: "T", Trashed: 1}); found {
		t.Fatal("item in the trash")
	}
	raw, err := cbor.Marshal(map[string]string{"type": "x-future"})
	ok(t, err)
	unsupported, err := items.ParsePlain(raw)
	ok(t, err)
	if _, found := machine.FromPlain(id, unsupported); found {
		t.Fatal("unsupported item interpreted")
	}
	for _, v := range []fmt.Stringer{s, s.Fields[0], machine.Entry{}} {
		if v.String() != crypto.Redacted {
			t.Fatal("not redacted")
		}
	}
	for _, v := range []fmt.GoStringer{s, s.Fields[0], machine.Entry{}} {
		if v.GoString() != crypto.Redacted {
			t.Fatal("not redacted")
		}
	}
	if fmt.Sprintf("%v %#v", s, s.Fields) == "" {
		t.Fatal("format")
	}
}

func TestUsable(t *testing.T) {
	e := &machine.Entry{Fetched: 100, TTL: 10}
	ok(t, e.Usable(100))
	ok(t, e.Usable(109))
	want(t, e.Usable(110), machine.ErrExpired)
	e.Fetched = ^uint64(0) - 5
	want(t, e.Usable(0), machine.ErrExpired)
}

func TestCheckTTL(t *testing.T) {
	ok(t, machine.CheckTTL(1))
	ok(t, machine.CheckTTL(machine.MaxTTL))
	want(t, machine.CheckTTL(0), machine.ErrTTL)
	want(t, machine.CheckTTL(machine.MaxTTL+1), machine.ErrTTL)
	if machine.ErrTTL.Error() == "" {
		t.Fatal("error text")
	}
}

func TestApprove(t *testing.T) {
	w := newWorld(t)
	m := w.initMachine(newStore())
	req, err := m.Request("web-01")
	ok(t, err)
	ok(t, w.e.SyncVaultLog(w.ctx, w.vault))
	l := w.admin.Log()
	base := machine.ApproveParams{Vault: w.e.VaultLog(w.vault), Name: "prod", Identity: w.admin.Identity(),
		Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req, Typed: m.Identity().Fingerprint(),
		TKs: []crypto.Secret{w.tk}}
	cases := []struct {
		name   string
		mod    func(*machine.ApproveParams)
		target error
	}{
		{"other fingerprint", func(p *machine.ApproveParams) { p.Typed = crypto.Fingerprint(crypto.Kid{3}) }, machine.ErrTrust},
		{"bad name", func(p *machine.ApproveParams) { p.Name = "" }, machine.ErrInvalid},
		{"empty vault log", func(p *machine.ApproveParams) { p.Vault = logs.NewVaultLog(w.vault, nil) }, machine.ErrInvalid},
		{"missing epochs", func(p *machine.ApproveParams) { p.TKs = nil }, machine.ErrInvalid},
		{"envelope too large", func(p *machine.ApproveParams) {
			p.TKs = []crypto.Secret{bytes.Repeat([]byte{1}, 300<<10)}
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := base
			c.mod(&p)
			_, _, err := machine.Approve(p)
			if err == nil {
				t.Fatal("accepted")
			}
			if c.target != nil {
				want(t, err, c.target)
			}
		})
	}
	e, g, err := machine.Approve(base)
	ok(t, err)
	if e.Hash() != g.Entry || g.Vault != w.vault {
		t.Fatal("grant does not name its entry")
	}
	m.Identity().Keys() // accessor
}

// TestApproveShared (05 MA-6, OI-42): a machine is granted only vaults owned by one account that was their only
// account principal; a vault with another account's grant or owned by an org is ErrShared.
func TestApproveShared(t *testing.T) {
	w := newWorld(t)
	m := w.initMachine(newStore())
	req, err := m.Request("web-01")
	ok(t, err)
	ok(t, w.e.SyncVaultLog(w.ctx, w.vault))
	bob, _ := w.account("bob")
	dir := logs.NewDirectory()
	ok(t, dir.AddAccount(w.admin.Log()))
	ok(t, dir.AddAccount(bob.Log()))
	l := w.admin.Log()
	signer := logs.Signer{Account: l.Account(), Ref: l.Head()}
	entries := w.e.VaultLog(w.vault).Entries()
	last := entries[len(entries)-1]
	prev := last.Hash()
	bobRef := bob.Log().Ref()
	grant, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &prev, Type: logs.TypeGrant,
		Signers: []logs.Signer{signer}, Body: logs.GrantBody{Principal: logs.Principal{Account: &bobRef},
			Bundle: logs.KeyOf(bob.Log().Epoch().Identity), Role: logs.RoleRead, Envelope: logs.Hash{1}}})
	ok(t, err)
	shared, err := logs.ReplayVault(w.vault, dir, append(entries, grant.Sign(w.admin.Identity())))
	ok(t, err)

	org := logs.NewID()
	og, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindOrg, ID: org}, Type: logs.TypeGenesis,
		Signers: []logs.Signer{signer}, Body: logs.OrgGenesisBody{Org: org, Owner: l.Ref(), Threshold: 1}})
	ok(t, err)
	o, err := logs.ReplayOrg(org, dir, []*logs.Entry{og.Sign(w.admin.Identity())})
	ok(t, err)
	ok(t, dir.AddOrg(o))
	ov := logs.NewID()
	ref, head := o.Ref(), o.Head()
	vg, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: ov}, Type: logs.TypeGenesis,
		Signers: []logs.Signer{signer}, OrgRef: &head, Body: logs.VaultGenesisBody{Vault: ov, Owner: logs.Owner{Org: &ref},
			Kind: logs.VaultSecrets, TKCommit: logs.TKCommit(ov, 0, w.tk)}})
	ok(t, err)
	orgOwned, err := logs.ReplayVault(ov, dir, []*logs.Entry{vg.Sign(w.admin.Identity())})
	ok(t, err)

	for name, v := range map[string]*logs.VaultLog{"shared": shared, "org-owned": orgOwned} {
		_, _, err := machine.Approve(machine.ApproveParams{Vault: v, Name: "prod", Identity: w.admin.Identity(),
			Signer: signer, Request: req, Typed: m.Identity().Fingerprint(), TKs: []crypto.Secret{w.tk}})
		if !errors.Is(err, machine.ErrShared) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
