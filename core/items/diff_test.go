package items

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

func TestSecretKind(t *testing.T) { // HI-6
	secret := []string{KindHidden, KindPassword, KindPIN, KindCardNumber, KindCardCVV, KindSSHPrivateKey,
		KindPassphrase, KindAPIKey, KindAPISecret}
	public := []string{KindText, KindEmail, KindPhone, KindDate, KindUsername, KindCardHolder, KindCardExpiry,
		KindGivenName, KindFamilyName, KindAddress, KindCompany, KindSSHPublicKey, "unknown"}
	for _, k := range secret {
		if !SecretKind(k) {
			t.Errorf("%s not secret", k)
		}
	}
	for _, k := range public {
		if SecretKind(k) {
			t.Errorf("%s secret", k)
		}
	}
}

// ch is a short constructor for expected changes.
func ch(path, kind string, secret bool, old, cur string) Change {
	return Change{Path: path, Kind: kind, Secret: secret, Old: old, New: cur}
}

func TestDiff(t *testing.T) { // HI-6
	att := func(id byte, name string, n uint64) AttachmentRef {
		return AttachmentRef{ID: ID{id}, Name: name, MediaType: "text/plain", Length: n}
	}
	base := func() *Plain {
		return &Plain{Type: TypeLogin, Title: "Mail", URLs: []string{"https://a.example.org", "https://b.example.org"},
			Fields: []Field{{Kind: KindUsername, Value: "alice"}, {Kind: KindPassword, Value: "old"},
				{Kind: KindText, Label: "Note", Value: "x"}, {Kind: KindText, Label: "Note", Value: "y"}},
			Notes: "n1", TOTP: &TOTP{Secret: []byte{1}}, Tags: []string{"work"},
			Attachments: []AttachmentRef{att(1, "a.txt", 3)}}
	}
	for name, tc := range map[string]struct {
		mod  func(p *Plain)
		want []Change
	}{
		"same": {func(p *Plain) {}, nil},
		"type": {func(p *Plain) { p.Type = TypeNote }, []Change{ch("type", Changed, false, TypeLogin, TypeNote)}},
		"title-changed": {func(p *Plain) { p.Title = "Post" },
			[]Change{ch("title", Changed, false, "Mail", "Post")}},
		"title-removed": {func(p *Plain) { p.Title = "" }, []Change{ch("title", Removed, false, "Mail", "")}},
		"urls": {func(p *Plain) { p.URLs = []string{"https://b.example.org", "https://c.example.org"} },
			[]Change{ch("url", Removed, false, "https://a.example.org", ""),
				ch("url", Added, false, "", "https://c.example.org")}},
		"url-order-only": {func(p *Plain) { p.URLs = []string{"https://b.example.org", "https://a.example.org"} }, nil},
		"password": {func(p *Plain) { p.Fields[1].Value = "new" },
			[]Change{ch("field:password", Changed, true, "old", "new")}},
		"labelled-second": {func(p *Plain) { p.Fields[3].Value = "z" },
			[]Change{ch("field:Note", Changed, false, "y", "z")}},
		"field-removed": {func(p *Plain) { p.Fields = p.Fields[:3] },
			[]Change{ch("field:Note", Removed, false, "y", "")}},
		"field-added": {func(p *Plain) { p.Fields = append(p.Fields, Field{Kind: KindPIN, Value: "1234"}) },
			[]Change{ch("field:pin", Added, true, "", "1234")}},
		"field-emptied": {func(p *Plain) { p.Fields[0].Value = "" },
			[]Change{ch("field:username", Changed, false, "alice", "")}},
		"notes": {func(p *Plain) { p.Notes = "n2" }, []Change{ch("notes", Changed, true, "n1", "n2")}},
		"totp-changed": {func(p *Plain) { p.TOTP = &TOTP{Secret: []byte{2}} },
			[]Change{ch("totp", Changed, true, "", "")}},
		"totp-removed": {func(p *Plain) { p.TOTP = nil }, []Change{ch("totp", Removed, true, "", "")}},
		"passkey-added": {func(p *Plain) {
			p.Passkey = &Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, PrivateKey: []byte{3}}
		}, []Change{ch("passkey", Added, true, "", "")}},
		"tags": {func(p *Plain) { p.Tags = []string{"home"} },
			[]Change{ch("tag", Removed, false, "work", ""), ch("tag", Added, false, "", "home")}},
		"attachments": {func(p *Plain) { p.Attachments = []AttachmentRef{att(2, "b.txt", 1048576)} },
			[]Change{ch("attachment", Removed, false, "a.txt (3 bytes)", ""),
				ch("attachment", Added, false, "", "b.txt (1048576 bytes)")}},
		"attachment-rewrapped": {func(p *Plain) { p.Attachments[0].Key = []byte{9} }, nil},
		"trashed": {func(p *Plain) { p.Trashed = 1700000000 },
			[]Change{ch("trashed", Added, false, "", "1700000000")}},
	} {
		a, b := base(), base()
		tc.mod(b)
		if got := Diff(a, b); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
	// Reverse direction: added becomes removed; nil structures on both sides are equal.
	a := &Plain{Type: TypeNote}
	b := &Plain{Type: TypeNote, Notes: "s", TOTP: &TOTP{Secret: []byte{1}}, Trashed: 5}
	want := []Change{ch("notes", Added, true, "", "s"), ch("totp", Added, true, "", ""),
		ch("trashed", Added, false, "", "5")}
	if got := Diff(a, b); !reflect.DeepEqual(got, want) {
		t.Fatalf("added: %+v", got)
	}
	want = []Change{ch("notes", Removed, true, "s", ""), ch("totp", Removed, true, "", ""),
		ch("trashed", Removed, false, "5", "")}
	if got := Diff(b, a); !reflect.DeepEqual(got, want) {
		t.Fatalf("removed: %+v", got)
	}
	pk := &Plain{Type: TypeLogin, Passkey: &Passkey{CredentialID: []byte{1}, RPID: "a", UserHandle: []byte{2}, PrivateKey: []byte{3}}}
	pk2 := &Plain{Type: TypeLogin, Passkey: &Passkey{CredentialID: []byte{1}, RPID: "a", UserHandle: []byte{2}, PrivateKey: []byte{4}}}
	if got := Diff(pk, pk2); !reflect.DeepEqual(got, []Change{ch("passkey", Changed, true, "", "")}) {
		t.Fatalf("passkey changed: %+v", got)
	}
	if got := Diff(pk, &Plain{Type: TypeLogin}); !reflect.DeepEqual(got, []Change{ch("passkey", Removed, true, "", "")}) {
		t.Fatalf("passkey removed: %+v", got)
	}
	// A change prints redacted.
	if s := fmt.Sprint(ch("notes", Changed, true, "secret", "secret2")); s != crypto.Redacted {
		t.Fatalf("change prints %q", s)
	}
}

func TestTrash(t *testing.T) { // TR-1, TR-3
	live := &Plain{Type: TypeNote}
	if live.InTrash() || live.TrashExpired(1<<40) {
		t.Fatal("live item in trash")
	}
	const at = 1_767_225_600 // 2026-01-01
	p := &Plain{Type: TypeNote, Trashed: at}
	if !p.InTrash() {
		t.Fatal("not in trash")
	}
	for _, tc := range []struct {
		typ          string
		trashed, now uint64
		want         bool
	}{
		{TypeNote, at, at - 1, false}, {TypeNote, at, at, false}, {TypeNote, at, at + TrashRetention - 1, false},
		{TypeNote, at, at + TrashRetention, true}, {TypeNote, at, 1 << 40, true},
		{TypeNote, at + 5, at + 4 + TrashRetention, false}, {TypeNote, at + 5, at + 5 + TrashRetention, true},
		{TypeNote, at - 1, 1 << 40, false}, {TypeNote, at - 5, at - 10, false}, // a clock that was never set
		{"future", at, at, false}, {"future", at, 1 << 40, false},
		{TypeAgent, at, at, false}, {TypeAgent, at, 1 << 40, false},
	} {
		if got := (&Plain{Type: tc.typ, Trashed: tc.trashed}).TrashExpired(tc.now); got != tc.want {
			t.Errorf("%s of %d at %d: %v", tc.typ, tc.trashed, tc.now, got)
		}
	}
	// The trash marker is part of every type except the tombstone (IT-11).
	for typ := range typeSpecs {
		q := &Plain{Type: typ, Trashed: 1}
		switch typ {
		case TypeTOTP:
			q.TOTP = &TOTP{Secret: []byte{1}}
		case TypeFile:
			q.Attachments = []AttachmentRef{{ID: ID{1}, Name: "a", MediaType: "b", Chunks: 1, Hashes: []Hash{{}},
				Key: make([]byte, wrappedKeySize)}}
		case TypeAgent:
			q.Title, q.Agent = "agent", testAgentRecord()
		}
		_, err := q.encode()
		if (err == nil) == (typ == TypeTombstone) {
			t.Errorf("%s with trashed: %v", typ, err)
		}
	}
	// trashed round-trips; an encoded zero is not canonical (absent when live).
	b, err := p.encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlain(b)
	if err != nil || got.Trashed != at {
		t.Fatalf("parse: %v", err)
	}
	if _, err := ParsePlain(encode(t, map[string]any{"type": TypeNote, "trashed": uint64(0)})); err == nil {
		t.Fatal("trashed 0 accepted")
	}
}
