package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestMergeEditParts (04 SY-3a): each content flag of 'item edit' is one part: it is applied to another device's
// revision, which keeps everything else, and conflicts exactly when that device changed the same part to something else.
func TestMergeEditParts(t *testing.T) {
	t.Parallel()
	field := func(kind, v string) items.Field { return items.Field{Kind: kind, Value: v} }
	content := func(v string) *items.Plain {
		return &items.Plain{Type: items.TypeLogin, Title: v, URLs: []string{v}, Tags: []string{v}, Notes: v,
			TOTP: &items.TOTP{Secret: []byte(v)}, Fields: []items.Field{field(items.KindUsername, v),
				field(items.KindPassword, v), field(items.KindAPIKey, v), field(items.KindAPISecret, v),
				field(items.KindSSHPrivateKey, v), field(items.KindSSHPublicKey, v), field(items.KindPassphrase, v),
				field(items.KindText, v)}}
	}
	for _, c := range []struct {
		name  string
		f     itemFlags
		kinds []string // the fields the part consists of
		get   func(p *items.Plain) any
	}{
		{"title", itemFlags{title: "x"}, nil, func(p *items.Plain) any { return p.Title }},
		{"URLs", itemFlags{urls: multi{"x"}}, nil, func(p *items.Plain) any { return p.URLs }},
		{"tags", itemFlags{tags: multi{"x"}}, nil, func(p *items.Plain) any { return p.Tags }},
		{"notes", itemFlags{notes: true}, nil, func(p *items.Plain) any { return p.Notes }},
		{"TOTP configuration", itemFlags{totp: true}, nil, func(p *items.Plain) any { return p.TOTP }},
		{"user name", itemFlags{username: "x"}, []string{items.KindUsername}, nil},
		{"password", itemFlags{password: true}, []string{items.KindPassword}, nil},
		{"password", itemFlags{generate: 9}, []string{items.KindPassword}, nil},
		{"API key", itemFlags{key: true}, []string{items.KindAPIKey}, nil},
		{"API secret", itemFlags{secret: true}, []string{items.KindAPISecret}, nil},
		{"SSH key", itemFlags{passphrase: true}, []string{items.KindSSHPrivateKey, items.KindSSHPublicKey, items.KindPassphrase}, nil},
		{"SSH key", itemFlags{privateKey: "x"}, []string{items.KindSSHPrivateKey, items.KindSSHPublicKey, items.KindPassphrase}, nil},
		{"SSH key", itemFlags{publicKey: "x"}, []string{items.KindSSHPrivateKey, items.KindSSHPublicKey, items.KindPassphrase}, nil},
	} {
		parts := c.f.parts()
		if len(parts) != 1 || parts[0].name != c.name {
			t.Fatalf("%s: parts %+v", c.name, parts)
		}
		base, mine, theirs := content("base"), content("mine"), content("theirs")
		if _, err := mergeEdit(base, mine, theirs, parts); err == nil || !strings.Contains(err.Error(), "("+c.name+")") {
			t.Errorf("%s: another value: %v", c.name, err)
		}
		// What this device did not edit comes from the other device; what it edited, from the edit.
		cur := content("theirs")
		want := content("theirs")
		for _, p := range parts {
			p.set(cur, base)
			p.set(want, mine)
		}
		got, err := mergeEdit(base, mine, cur, parts)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: merged %+v (%v), want %+v", c.name, got, err, want)
		}
		if c.get != nil && !reflect.DeepEqual(c.get(got), c.get(mine)) {
			t.Errorf("%s: not applied", c.name)
		}
		for _, k := range c.kinds {
			if fieldValueOf(got, k) != "mine" {
				t.Errorf("%s: %s not applied", c.name, k)
			}
		}
		if fieldValueOf(got, items.KindText) != "theirs" {
			t.Errorf("%s: the edit replaced another field", c.name)
		}
		// Both devices made the same change.
		if got, err := mergeEdit(base, mine, mine, parts); err != nil || !reflect.DeepEqual(got, mine) {
			t.Errorf("%s: the same change: %v", c.name, err)
		}
	}
	if n := (&itemFlags{}).parts(); n != nil {
		t.Fatalf("parts without flags: %+v", n)
	}
	// An item that is no longer the one the user saw is not edited.
	for want, cur := range map[string]*items.Plain{"deleted or replaced": {Type: items.TypeTombstone},
		"to the trash": {Trashed: 1}} {
		if _, err := mergeEdit(&items.Plain{}, &items.Plain{}, cur, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	// A field that only the edit has is added.
	add := itemFlags{username: "x"}
	got, err := mergeEdit(&items.Plain{}, &items.Plain{Fields: []items.Field{field(items.KindUsername, "x")}}, &items.Plain{Title: "t"},
		add.parts())
	if err != nil || got.Title != "t" || fieldValueOf(got, items.KindUsername) != "x" {
		t.Fatalf("added field: %+v %v", got, err)
	}
	if !sameTOTP(nil, nil) || sameTOTP(nil, &items.TOTP{Secret: []byte("a")}) {
		t.Fatal("sameTOTP without a configuration")
	}
}

// TestWritesOnlyWhatWasSeen (04 SY-3a): writeItem never replaces an existing item, and an agent record is replaced
// only as it was read; the record's other content stays.
func TestWritesOnlyWhatWasSeen(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	x := openDeviceForTest(t, a)
	ctx, v, id := t.Context(), x.personal(), logs.NewID()
	noErr(t, x.writeItem(ctx, v, id, &items.Plain{Type: items.TypeNote, Title: "one"}))
	if err := x.writeItem(ctx, v, id, &items.Plain{Type: items.TypeNote, Title: "two"}); err != errChanged {
		t.Fatalf("writeItem over an item: %v", err)
	}
	rev, err := x.eng.Open(v, id)
	noErr(t, err)
	if _, err := seenOnly(rev, items.Triple{}); err != errChanged {
		t.Fatalf("another revision: %v", err)
	}
	if _, err := seenOnly(nil, items.Triple{}); err == nil {
		t.Fatal("no revision accepted")
	}
	if p, err := seenOnly(rev, rev.Triple()); err != nil || p.Title != "one" {
		t.Fatalf("the seen revision: %+v %v", p, err)
	}

	record := func(n byte) *items.AgentRecord {
		return &items.AgentRecord{ID: items.ID{9}, Kid: make([]byte, 32), Secrets: []items.AgentSecret{{Handle: "h",
			Item: items.ID{n}, Hosts: []string{"api.example.org"}}}}
	}
	agent := logs.NewID()
	noErr(t, x.writeAgentRecord(ctx, v, agent, "bot", record(1)))
	noErr(t, x.writeItemWith(ctx, v, agent, func(_ *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		p, err := cur.Plain()
		noErr(t, err)
		p.Notes = "keep"
		return p, nil
	}))
	noErr(t, x.writeAgentRecord(ctx, v, agent, "bot2", record(2)))
	rev, err = x.eng.Open(v, agent)
	noErr(t, err)
	p, err := rev.Plain()
	noErr(t, err)
	if p.Title != "bot2" || p.Notes != "keep" || p.Agent.Secrets[0].Item != (items.ID{2}) {
		t.Fatalf("replaced record: %+v", p)
	}
}
