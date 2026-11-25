package agent

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestFindRecord(t *testing.T) { // AG-6
	own, other, machine := logs.ID{1}, logs.ID{2}, logs.ID{0xa6}
	rec := func(id logs.ID) *items.Plain {
		return &items.Plain{Type: items.TypeAgent, Title: "claude", Agent: &items.AgentRecord{ID: items.ID(id),
			Kid: make([]byte, 32)}}
	}
	live := Candidate{Vault: logs.ID{9}, Item: logs.ID{8}, Author: own, Plain: rec(machine)}
	trashed := live
	trashed.Plain = rec(machine)
	trashed.Plain.Trashed = 1
	cases := []struct {
		name string
		list []Candidate
		err  error
	}{
		{"one", []Candidate{live}, nil},
		{"none", nil, ErrNoRecord},
		{"unsupported plaintext", []Candidate{{Author: own}, live}, nil},
		{"other author", []Candidate{{Author: other, Plain: rec(machine)}}, ErrNoRecord},
		{"other machine", []Candidate{{Author: own, Plain: rec(logs.ID{7})}}, ErrNoRecord},
		{"trashed", []Candidate{trashed}, ErrNoRecord},
		{"two", []Candidate{live, live}, ErrAmbiguous},
		{"note", []Candidate{{Author: own, Plain: &items.Plain{Type: items.TypeNote}}, live}, nil},
	}
	for _, tc := range cases {
		f, err := FindRecord(tc.list, own, machine)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if err == nil && (f.Name != "claude" || f.Vault != (logs.ID{9}) || f.Item != (logs.ID{8}) || f.Record == nil) {
			t.Errorf("%s: %+v", tc.name, f)
		}
	}
}

func TestValue(t *testing.T) { // AG-9, AG-11
	fs := []items.Field{{Kind: items.KindUsername, Label: "user", Value: "u"}, {Kind: items.KindPassword, Value: "pw"},
		{Kind: items.KindHidden, Label: "token", Value: "tok"}}
	login := &items.Plain{Type: items.TypeLogin, Fields: fs}
	cases := []struct {
		name  string
		p     *items.Plain
		field string
		want  string
		err   error
	}{
		{"default kind", login, "", "pw", nil},
		{"label", login, "token", "tok", nil},
		{"kind", login, items.KindUsername, "u", nil},
		{"missing field", login, "otp", "", ErrSecretItem},
		{"value label", &items.Plain{Type: items.TypeNote, Fields: []items.Field{{Kind: items.KindText, Value: "a"},
			{Kind: items.KindText, Label: "value", Value: "b"}}}, "", "b", nil},
		{"first field", &items.Plain{Type: items.TypeNote, Fields: []items.Field{{Kind: items.KindText, Value: "a"}}},
			"", "a", nil},
		{"no fields", &items.Plain{Type: items.TypeNote}, "", "", ErrSecretItem},
		{"empty value", &items.Plain{Type: items.TypeNote, Fields: []items.Field{{Kind: items.KindText}}}, "", "",
			ErrSecretItem},
		{"unsupported", &items.Plain{Type: "future", Fields: fs}, "", "", ErrSecretItem},
		{"preferred kind after another", &items.Plain{Type: items.TypeNote, Fields: []items.Field{
			{Kind: items.KindAddress, Value: "addr"}, {Kind: items.KindAPIKey, Value: "key"}}}, "", "key", nil},
		{"outside the schema", nil, "", "", ErrSecretItem},
		{"tombstone", &items.Plain{Type: items.TypeTombstone, Fields: fs}, "", "", ErrSecretItem},
		{"trashed", &items.Plain{Type: items.TypeLogin, Fields: fs, Trashed: 1}, "", "", ErrSecretItem},
	}
	for _, tc := range cases {
		v, err := Value(tc.p, tc.field)
		if !errors.Is(err, tc.err) || string(v) != tc.want {
			t.Errorf("%s: %q %v", tc.name, v, err)
		}
	}
}
