package sync

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Internal tests that kill surviving mutants (mutation testing, docs/mutation-equivalents.md).

// TestLimitsBeforeDecoding: every size limit rejects an oversized input without decoding it (no allocation), and an
// input of exactly the limit reaches the decoder.
func TestLimitsBeforeDecoding(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for _, d := range []struct {
		name   string
		limit  int
		decode func([]byte) error
	}{
		{"decodeRequest", MaxRendezvousRequest, func(b []byte) error { _, err := decodeRequest(b); return err }},
		{"decodeResponse", MaxRendezvousResponse, func(b []byte) error { _, err := decodeResponse(b); return err }},
		{"DecodeGossipRecord", MaxGossipRecord, func(b []byte) error { _, err := DecodeGossipRecord(b); return err }},
		{"DecodeHandover", account.MaxHandover, func(b []byte) error { _, err := DecodeHandover(b); return err }},
		{"DecodeHeadRecord", MaxHeadRecord, func(b []byte) error { _, err := DecodeHeadRecord(b); return err }},
		{"OpenState", MaxStateFile, func(b []byte) error { _, err := OpenState(key, ID{1}, b); return err }},
	} {
		t.Run(d.name, func(t *testing.T) {
			over := make([]byte, d.limit+1)
			if err := d.decode(over); err == nil {
				t.Fatal("oversized input accepted")
			}
			if n := testing.AllocsPerRun(10, func() { _ = d.decode(over) }); n != 0 {
				t.Fatalf("oversized input: %v allocations, want 0 (decoded despite the limit)", n)
			}
			exact := make([]byte, d.limit)
			if n := testing.AllocsPerRun(10, func() { _ = d.decode(exact) }); n == 0 {
				t.Fatal("input of exactly the limit was not decoded")
			}
		})
	}
}

// nonCanonical re-encodes the version 1 of a map with a "v" key in a longer form: the decoder fills the value and
// only the canonical-form check rejects it.
func nonCanonical(t *testing.T, b []byte) []byte {
	t.Helper()
	i := bytes.Index(b, []byte{0x61, 'v', 0x01})
	if i < 0 {
		t.Fatal("no v: 1")
	}
	return append(append(append([]byte{}, b[:i+2]...), 0x18, 0x01), b[i+3:]...)
}

// TestNonCanonicalState: a state file or state that decodes but is not canonical is refused.
func TestNonCanonicalState(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	holder := ID{1}
	s := &ClientState{V: 1, Holder: holder, Joined: JoinedGenesis, Status: StatusConfirmed, Counter: 3,
		Logs: Logs{Orgs: []LogHWM{}, Vaults: []LogHWM{}}, Heads: []HeadState{}, Peers: []Pin{}, Orgs: []OrgPin{},
		Machines: []MachinePin{}, Gossip: []GossipSeen{}}
	if _, err := DecodeState(s.Encode()); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeState(nonCanonical(t, s.Encode())); !errors.Is(err, ErrState) {
		t.Fatalf("non-canonical state: %v", err)
	}
	b := must(SealState(key, s))
	if _, err := OpenState(key, holder, b); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenState(key, holder, nonCanonical(t, b)); !errors.Is(err, ErrState) {
		t.Fatalf("non-canonical file: %v", err)
	}
	// The state's counter above the file's (both bound by the AD of the file's counter).
	ad := must(cbor.Marshal(stateAD{Holder: holder, File: StateFile, Counter: 2}))
	ct := must(crypto.CAEADSeal(key, labelState, ad, s.Encode()))
	f := must(cbor.Marshal(sealedFile{V: 1, Counter: 2, Sealed: ct}))
	if _, err := OpenState(key, holder, f); !errors.Is(err, ErrState) {
		t.Fatalf("counter above the file's: %v", err)
	}
	k1, _, err := NewStateKey(key, holder)
	if err != nil {
		t.Fatal(err)
	}
	k2, _, _ := NewStateKey(key, holder)
	if bytes.Equal(k1, k2) {
		t.Fatal("state keys are not random")
	}
}

// TestCloneIndependent: every list of a cloned state can be changed without changing the original.
func TestCloneIndependent(t *testing.T) {
	s := &ClientState{Logs: Logs{Orgs: []LogHWM{{ID: ID{1}}}, Vaults: []LogHWM{{ID: ID{1}}}},
		Heads: []HeadState{{Vault: ID{1}}}, Peers: []Pin{{State: PinSeen}}, Orgs: []OrgPin{{State: PinSeen}},
		Machines: []MachinePin{{Machine: ID{1}}}, Gossip: []GossipSeen{{Authority: ID{1}}}, Switches: []Switch{{At: 1}}}
	c := s.clone()
	c.Logs.Orgs[0].ID = ID{2}
	c.Logs.Vaults[0].ID = ID{2}
	c.Heads[0].Vault = ID{2}
	c.Peers[0].State = PinVerified
	c.Orgs[0].State = PinVerified
	c.Machines[0].Machine = ID{2}
	c.Gossip[0].Authority = ID{2}
	c.Switches[0].At = 2
	if s.Logs.Orgs[0].ID != (ID{1}) || s.Logs.Vaults[0].ID != (ID{1}) || s.Heads[0].Vault != (ID{1}) ||
		s.Peers[0].State != PinSeen || s.Orgs[0].State != PinSeen || s.Machines[0].Machine != (ID{1}) ||
		s.Gossip[0].Authority != (ID{1}) || s.Switches[0].At != 1 {
		t.Fatal("the clone shares a list with the original")
	}
}

// TestMergeDetails: earliest keeps a set time, an org pin stays tofu when merged with tofu, and a mark of a new
// org at seq 0 is taken over.
func TestMergeDetails(t *testing.T) {
	five, three := uint64(5), uint64(3)
	if got := earliest(&five, nil); got == nil || *got != 5 {
		t.Fatal("earliest(5, nil)")
	}
	if got := earliest(&five, &three); *got != 3 {
		t.Fatal("earliest(5, 3)")
	}
	ref := logs.OrgRef{Org: ID{1}, Genesis: Hash{1}}
	w := &ClientState{Orgs: []OrgPin{{Org: ref, State: PinTOFU, Since: 5}}}
	mergeOrgs(w, []OrgPin{{Org: ref, State: PinTOFU, Since: 7}})
	if w.Orgs[0].State != PinTOFU {
		t.Fatal("tofu merged into verified")
	}
	got, err := mergeHWM(nil, LogHWM{ID: ID{1}, HWM: LogRef{Seq: 0, Hash: Hash{1}}})
	if err != nil || len(got) != 1 {
		t.Fatal("new mark at seq 0", got, err)
	}
}

// TestFileStoreCleanup: a failed save leaves no temporary file; syncDir reports the cause of a failed open and a
// failed sync.
func TestFileStoreCleanup(t *testing.T) {
	dir := t.TempDir()
	f := FileStore{Dir: dir}
	defer func(w func(*os.File, []byte) error) { writeFile = w }(writeFile)
	writeFile = func(*os.File, []byte) error { return errors.New("boom") }
	if err := f.Save("state", []byte("x")); err == nil {
		t.Fatal("save succeeded")
	}
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	if err := syncDir(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing directory: %v", err)
	}
	if err := syncDir(os.DevNull); err == nil {
		t.Fatal("fsync of a device that does not support it succeeded")
	}
}

// TestMatchSafetyOrder: a typed number above or below the expected one is a mismatch (not only one direction).
func TestMatchSafetyOrder(t *testing.T) {
	a, b := crypto.Kid{1}, crypto.Kid{2}
	want := []byte(strings.Join(strings.Fields(crypto.SafetyNumber(a, b)), ""))
	if err := matchSafety(string(want), a, b); err != nil {
		t.Fatal(err)
	}
	// The same digits with one raised (a greater string) and one lowered (a smaller string).
	up, down := append([]byte{}, want...), append([]byte{}, want...)
	for i := range up {
		if up[i] != '9' {
			up[i] = '9'
			break
		}
	}
	for i := range down {
		if down[i] != '0' {
			down[i] = '0'
			break
		}
	}
	for _, typed := range [][]byte{up, down} {
		if err := matchSafety(string(typed), a, b); !errors.Is(err, ErrMismatch) {
			t.Fatalf("%s accepted for %s", typed, want)
		}
	}
}
