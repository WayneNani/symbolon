package agent

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// testHintKey is the hint key of decisions a test builds itself.
var testHintKey = crypto.Secret(bytes.Repeat([]byte{7}, crypto.KeySize))

// table returns the hint table of a device that read the agent's record.
func (w *world) table() *HintTable {
	return NewHintTable(w.d.Identity(), w.owner.Account(), []Candidate{{Author: w.owner.Account(),
		Plain: &items.Plain{Type: items.TypeAgent, Title: "claude-ci", Agent: w.record}}})
}

func TestHint(t *testing.T) { // AG-28, AG-29, AG-30
	w := newWorld(t)
	r := w.request(t)
	if r.SealHint(nil) != nil {
		t.Fatal("hint without a key")
	}
	// The key reaches the agent inside every decision, a denial as well.
	env, err := Decide(w.d.Identity(), w.agent.Bundle(), r, items.AgentSecret{}, false, nil, w.d.Authority(), t0)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenDecision(w.agent, w.owner, r, env)
	if !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	slot := append(bytes.Clone(w.id[:]), r.SealHint(d.HintKey)...)
	if len(slot) != HintSlot {
		t.Fatalf("slot of %d bytes", len(slot))
	}
	tab := w.table()
	if fmt.Sprint(*tab) != crypto.Redacted || fmt.Sprintf("%#v", *tab) != crypto.Redacted {
		t.Fatal("table prints its keys")
	}
	name, got, err := OpenHint(tab.Encode(), slot, t0+MaxAge)
	if err != nil || name != "claude-ci" || got.Hash() != r.Hash() {
		t.Fatalf("%q %v %v", name, got, err)
	}

	flip := func(i int) []byte {
		b := bytes.Clone(slot)
		b[i] ^= 1
		return b
	}
	otherAccount := *tab
	otherAccount.Account = logs.ID{1}
	otherKey := *tab
	otherKey.Agents = []HintAgent{{Agent: w.id, Name: "claude-ci", Key: HintKey(w.d.Identity(), logs.ID{1})}}
	otherVersion := *tab
	otherVersion.V = 2
	garbage, err := crypto.CAEADSeal(d.HintKey, hintLabel, must(cbor.Marshal(hintAD{Account: r.Account, Agent: r.Agent})),
		make([]byte, RequestPayload))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		table, slot []byte
		now         uint64
	}{
		"no table":        {nil, slot, t0},
		"longer table":    {append(tab.Encode(), 0), slot, t0},
		"not canonical":   {bytes.Replace(tab.Encode(), []byte{0x61, 'v', 1}, []byte{0x61, 'v', 0x18, 1}, 1), slot, t0},
		"zeros":           {tab.Encode(), make([]byte, HintSlot), t0},
		"short":           {tab.Encode(), slot[:HintSlot-1], t0},
		"empty":           {tab.Encode(), nil, t0},
		"another agent":   {tab.Encode(), flip(0), t0},
		"changed":         {tab.Encode(), flip(HintSlot - 1), t0},
		"another account": {otherAccount.Encode(), slot, t0},
		"another version": {otherVersion.Encode(), slot, t0},
		"another key":     {otherKey.Encode(), slot, t0},
		"no request":      {tab.Encode(), append(bytes.Clone(w.id[:]), garbage...), t0},
		"old":             {tab.Encode(), slot, t0 + MaxAge + 1},
		"from the future": {tab.Encode(), slot, t0 - MaxAhead - 1},
	} {
		if _, _, err := OpenHint(c.table, c.slot, c.now); !errors.Is(err, ErrNoHint) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestHintTable: only live agent records of the own account get a key, each agent its own (AG-28, AG-30).
func TestHintTable(t *testing.T) {
	w := newWorld(t)
	own := w.owner.Account()
	plain := func(id byte, title string) *items.Plain {
		return &items.Plain{Type: items.TypeAgent, Title: title, Agent: &items.AgentRecord{ID: items.ID{id}}}
	}
	tab := NewHintTable(w.d.Identity(), own, []Candidate{
		{Author: own, Plain: plain(1, "one")},
		{Author: logs.ID{9}, Plain: plain(2, "a co-writer's")},
		{Author: own},
		{Author: own, Plain: &items.Plain{Type: items.TypeLogin, Title: "login"}},
		{Author: own, Plain: plain(3, "three")},
	})
	if len(tab.Agents) != 2 || tab.Agents[0].Name != "one" || tab.Agents[1].Name != "three" ||
		tab.Agents[1].Agent != (logs.ID{3}) || bytes.Equal(tab.Agents[0].Key, tab.Agents[1].Key) {
		t.Fatalf("%d agents", len(tab.Agents))
	}
}
