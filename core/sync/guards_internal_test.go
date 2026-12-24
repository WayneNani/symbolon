package sync

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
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

// fill gives every field of v a value, lists and pointers included, so that no path of the state stays unvisited.
func fill(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			fill(t, v.Field(i), path+"."+v.Type().Field(i).Name)
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, v.Elem(), path)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(t, v.Index(0), path+"[]")
	case reflect.Array:
		fill(t, v.Index(0), path)
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Uint8, reflect.Uint64:
		v.SetUint(1)
	default:
		t.Fatalf("%s: a state field of kind %v needs a line here", path, v.Kind())
	}
}

// sharedPaths returns the paths at which two equal values use the same memory; what lies behind one is not visited.
func sharedPaths(a, b reflect.Value, path string) []string {
	var out []string
	switch a.Kind() {
	case reflect.Struct:
		for i := range a.NumField() {
			out = append(out, sharedPaths(a.Field(i), b.Field(i), path+"."+a.Type().Field(i).Name)...)
		}
	case reflect.Pointer:
		if a.Pointer() == b.Pointer() {
			return []string{path}
		}
		return sharedPaths(a.Elem(), b.Elem(), path)
	case reflect.Slice:
		if a.Pointer() == b.Pointer() {
			return []string{path}
		}
		return sharedPaths(a.Index(0), b.Index(0), path+"[]")
	}
	return out
}

// TestCloneIndependent: every list of a cloned state can be changed without changing the original. What the clone
// shares stands here with the reason why nothing changes it in place; a new field that holds a reference fails the
// test until clone copies it or it has a line here.
func TestCloneIndependent(t *testing.T) {
	const (
		element = "an element of a list is replaced as a whole"
		whole   = "the value is replaced as a whole"
	)
	shared := map[string]string{
		".Heads[].Head.Prev":        element,
		".Heads[].Items":            element,
		".Heads[].IKKids":           element,
		".Heads[].Authors":          element,
		".Peers[].Verified":         element,
		".Switches[].Log":           element,
		".Switches[].Heads":         element,
		".Outbox[].Payload":         element,
		".Copies[].Entries":         element,
		".AccountLog[]":             element,
		".Tlog.View.Frontier":       whole + " (View.Extend)",
		".Tlog.View.Conflicts":      whole + " (View.Extend)",
		".Tlog.View.Tags[].Entries": "only View.Extend appends, on its own copy",
		".Tlog.Floor":               whole,
		".Tlog.Alarm":               whole,
		".Tlog.PQMin":               whole,
		".Tlog.Signed":              whole,
		".Tlog.Former":              whole,
		".Tlog.Witnesses[].Keys":    element,
		".Tlog.Witnesses[].Kid":     "dropped on reading (upgrade)",
		".Kept":                     whole,
	}
	s := &ClientState{}
	fill(t, reflect.ValueOf(s).Elem(), "")
	c := s.clone()
	if !reflect.DeepEqual(s, c) {
		t.Fatal("the clone differs")
	}
	got := sharedPaths(reflect.ValueOf(s).Elem(), reflect.ValueOf(c).Elem(), "")
	for _, p := range got {
		if shared[p] == "" {
			t.Errorf("%s: the clone shares it with the original", p)
		}
		delete(shared, p)
	}
	for p := range shared {
		t.Errorf("%s: not shared any more, remove the line", p)
	}
	if (&ClientState{}).clone().Tlog != nil {
		t.Error("a state without a tree got one")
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
