package sync

import (
	"testing"
)

// TestDecidedList: the decided agent requests stay sorted by id, lose the entries that ran out and the one decided
// again, and keep at most MaxAgentDecided entries, dropping those that run out first (07 CS-20).
func TestDecidedList(t *testing.T) {
	id := func(i int) ID { return ID{byte(i >> 8), byte(i)} }
	list := decided(nil, AgentDecided{Request: id(5), Until: 100}, 50)
	list = decided(list, AgentDecided{Request: id(3), Until: 200}, 50)
	list = decided(list, AgentDecided{Request: id(9), Until: 49}, 50) // ran out already: kept only as the new one
	if len(list) != 3 || list[0].Request != id(3) || list[1].Request != id(5) || list[2].Request != id(9) {
		t.Fatalf("sorted: %v", list)
	}
	list = decided(list, AgentDecided{Request: id(5), Until: 300}, 50) // decided again (after a stale period)
	if len(list) != 2 || list[1].Until != 300 {
		t.Fatalf("again: %v", list)
	}
	// An entry is kept while Until ≥ now.
	if got := decided(list, AgentDecided{Request: id(1), Until: 400}, 200); len(got) != 3 {
		t.Fatalf("until = now: %v", got)
	}
	if got := decided(list, AgentDecided{Request: id(1), Until: 400}, 201); len(got) != 2 {
		t.Fatalf("until < now: %v", got)
	}
	// Full: the entry that runs out first is dropped, never the new one.
	var full []AgentDecided
	for i := range MaxAgentDecided {
		full = append(full, AgentDecided{Request: id(i + 10), Until: uint64(1000 + i)})
	}
	got := decided(full, AgentDecided{Request: id(1), Until: 999}, 0)
	if len(got) != MaxAgentDecided || got[0].Request != id(1) || got[1].Request != id(11) {
		t.Fatalf("full: %d %v %v", len(got), got[0], got[1])
	}
	if !ascendingIDs(got) {
		t.Fatal("not sorted")
	}
}

func ascendingIDs(list []AgentDecided) bool { return ascending(list, agentDecidedKey) }
