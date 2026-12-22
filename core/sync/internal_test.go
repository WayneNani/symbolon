package sync

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestMustPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("must did not panic")
		}
	}()
	must(0, errors.New("x"))
}

func TestErrorIs(t *testing.T) {
	for _, c := range []struct {
		err    Error
		target error
		want   bool
	}{
		{ErrRollback, items.ErrRollback, true},
		{ErrFork, items.ErrFork, true},
		{ErrMissing, items.ErrMissing, true},
		{ErrRollback, items.ErrFork, false},
		{ErrState, items.ErrRollback, false},
	} {
		if got := errors.Is(c.err, c.target); got != c.want {
			t.Errorf("errors.Is(%v, %v) = %v", c.err, c.target, got)
		}
	}
	if classify(nil) != nil {
		t.Fatal("classify(nil)")
	}
	other := errors.New("other")
	if got := classify(other); got.Error() != other.Error() {
		t.Fatal("classify must pass other errors through")
	}
	for _, c := range []struct{ in, want error }{
		{items.ErrRollback, ErrRollback}, {logs.ErrRollback, ErrRollback}, {items.ErrFork, ErrFork},
		{logs.ErrFork, ErrFork}, {items.ErrMissing, ErrMissing}, {items.ErrAnchorPending, logs.ErrAnchorPending},
	} {
		got := classify(c.in)
		if !errors.Is(got, c.want) || !errors.Is(got, c.in) {
			t.Errorf("classify(%v) = %v", c.in, got)
		}
	}
}

func TestCanWrite(t *testing.T) {
	for r, want := range map[logs.Role]bool{logs.RoleWrite: true, logs.RoleAdmin: true, logs.RoleRead: false, logs.RoleNone: false} {
		if canWrite(r) != want {
			t.Errorf("canWrite(%q)", r)
		}
	}
}

func TestFileStoreFailures(t *testing.T) {
	dir := t.TempDir()
	f := FileStore{Dir: dir}
	boom := errors.New("boom")
	defer func(w func(*os.File, []byte) error, s func(string) error) { writeFile, syncDirectory = w, s }(writeFile, syncDirectory)
	writeFile = func(*os.File, []byte) error { return boom }
	if err := f.Save("state", []byte("x")); !errors.Is(err, boom) {
		t.Fatalf("write failure: %v", err)
	}
	writeFile = writeSync
	syncDirectory = func(string) error { return boom }
	if err := f.Save("state", []byte("x")); !errors.Is(err, boom) {
		t.Fatalf("dir sync failure: %v", err)
	}
	syncDirectory = syncDir
	// writeSync on a closed file and syncDir on a missing directory fail.
	tmp, err := os.CreateTemp(dir, "x")
	if err != nil {
		t.Fatal(err)
	}
	_ = tmp.Close()
	if writeSync(tmp, []byte("x")) == nil {
		t.Fatal("writeSync on a closed file")
	}
	if syncDir(filepath.Join(dir, "missing")) == nil {
		t.Fatal("syncDir on a missing directory")
	}
}

func TestOpenStateCrafted(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	holder, other := logs.ID{1}, logs.ID{2}
	s := &ClientState{V: 1, Holder: other, Joined: JoinedGenesis, Status: StatusConfirmed, Counter: 3}
	seal := func(adHolder ID, adCounter, fileCounter uint64, st *ClientState) []byte {
		ad := must(cbor.Marshal(stateAD{Holder: adHolder, File: StateFile, Counter: adCounter}))
		ct := must(crypto.CAEADSeal(key, labelState, ad, st.Encode()))
		return must(cbor.Marshal(sealedFile{V: 1, Counter: fileCounter, Sealed: ct}))
	}
	// The file opens for holder but the state names another holder.
	if _, err := OpenState(key, holder, seal(holder, 3, 3, s)); !errors.Is(err, ErrState) {
		t.Fatalf("holder mismatch: %v", err)
	}
	// The state's counter differs from the file's.
	s.Holder = holder
	if _, err := OpenState(key, holder, seal(holder, 4, 4, s)); !errors.Is(err, ErrState) {
		t.Fatalf("counter mismatch: %v", err)
	}
	if _, err := OpenState(key, holder, seal(holder, 3, 3, s)); err != nil {
		t.Fatal(err)
	}
}

func TestResolverOutsideCall(t *testing.T) {
	e := &Engine{peers: map[ID]*LogReplica{}}
	if _, err := e.peer(logs.ID{9}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown peer outside a call: %v", err)
	}
	if _, err := (resolver{e}).Org(logs.OrgRef{}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestDecodeRendezvous(t *testing.T) {
	req := must(cbor.Marshal(rendezvousRequest{Msg: []byte{1}, MAC: []byte{2}}))
	resp := must(cbor.Marshal(rendezvousResponse{Envelope: []byte{1}, MAC: []byte{2}}))
	if _, err := decodeRequest(req); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeResponse(resp); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"req-large":  second(decodeRequest(make([]byte, MaxRendezvousRequest+1))),
		"req-cbor":   second(decodeRequest([]byte{0xff})),
		"resp-large": second(decodeResponse(make([]byte, MaxRendezvousResponse+1))),
		"resp-cbor":  second(decodeResponse([]byte{0xff})),
	} {
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

func TestDecodeGossipPayload(t *testing.T) {
	good := gossipPayload{Logs: Logs{}, Heads: []HeadRef{{Vault: ID{1}}, {Vault: ID{2}}}}
	if _, err := decodeGossipPayload(must(cbor.Marshal(good))); err != nil {
		t.Fatal(err)
	}
	unsortedLogs := gossipPayload{Logs: Logs{Vaults: []LogHWM{{ID: ID{2}}, {ID: ID{1}}}}}
	unsortedHeads := gossipPayload{Heads: []HeadRef{{Vault: ID{2}}, {Vault: ID{1}}}}
	for name, b := range map[string][]byte{
		"cbor":           {0xff},
		"unsorted-logs":  must(cbor.Marshal(unsortedLogs)),
		"unsorted-heads": must(cbor.Marshal(unsortedHeads)),
	} {
		if _, err := decodeGossipPayload(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzDecodeRendezvous(f *testing.F) {
	f.Add(must(cbor.Marshal(rendezvousRequest{Msg: []byte{1}, MAC: []byte{2}})))
	f.Add(must(cbor.Marshal(rendezvousResponse{Envelope: []byte{1}, MAC: []byte{2}})))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := decodeRequest(b); err == nil {
			if !bytes.Equal(must(cbor.Marshal(r)), b) {
				t.Fatal("request does not re-encode")
			}
		}
		if r, err := decodeResponse(b); err == nil {
			if !bytes.Equal(must(cbor.Marshal(r)), b) {
				t.Fatal("response does not re-encode")
			}
		}
	})
}

func FuzzDecodeGossipPayload(f *testing.F) {
	f.Add(must(cbor.Marshal(gossipPayload{Heads: []HeadRef{{Vault: ID{1}}}})))
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := decodeGossipPayload(b); err == nil {
			if !bytes.Equal(must(cbor.Marshal(p)), b) {
				t.Fatal("payload does not re-encode")
			}
		}
	})
}

// TestFollowupSame: follow-ups are equal only if every field is; without removes only the first equal one.
func TestFollowupSame(t *testing.T) {
	base := Followup{Log: logs.LogID{Kind: logs.KindVault, ID: ID{1}}, Entry: LogRef{Seq: 1, Hash: Hash{1}},
		Kind: FollowEnvelope, Target: ID{2}, Payload: []byte{3}}
	if !same(base, base) {
		t.Fatal("equal follow-ups differ")
	}
	muts := map[string]func(f *Followup){
		"log":     func(f *Followup) { f.Log.ID = ID{9} },
		"entry":   func(f *Followup) { f.Entry.Seq = 9 },
		"kind":    func(f *Followup) { f.Kind = FollowMachineEnvelope },
		"target":  func(f *Followup) { f.Target = ID{9} },
		"role":    func(f *Followup) { f.Role = "read" },
		"payload": func(f *Followup) { f.Payload = []byte{9} },
	}
	for name, m := range muts {
		o := base
		m(&o)
		if same(base, o) {
			t.Errorf("%s: different follow-ups are equal", name)
		}
		list := []Followup{o, base, base}
		if got := without(list, base); len(got) != 2 || !same(got[0], o) {
			t.Errorf("%s: without %+v", name, got)
		}
		if got := without([]Followup{o}, base); len(got) != 1 {
			t.Errorf("%s: without removed a different follow-up", name)
		}
	}
}

// TestRefusal: a refusal reads like the transport error it wraps; only refusals of the log fetch itself count.
func TestRefusal(t *testing.T) {
	id, org := vaultLog(ID{1}), orgLog(ID{1})
	r := refusal{ErrForbidden, id}
	if r.Error() != ErrForbidden.Error() || !errors.Is(r, ErrForbidden) {
		t.Fatal("refusal")
	}
	for _, c := range []struct {
		err  error
		want bool
	}{
		{refusal{ErrForbidden, id}, true},
		{refusal{ErrNotFound, id}, true},
		{refusal{ErrRateLimited, id}, false},
		{refusal{ErrForbidden, org}, false},
		{ErrForbidden, false},
		{nil, false},
	} {
		if refused(c.err, id) != c.want {
			t.Errorf("refused(%v) = %v", c.err, !c.want)
		}
	}
}

// TestAccountCopyLimit: the copy is kept up to exactly copyLimit bytes; beyond it the state carries none, and a
// stored copy beyond it does not decode (07 CS-13).
func TestAccountCopyLimit(t *testing.T) {
	defer func(n int) { copyLimit = n }(copyLimit)
	r := NewLogReplica(logs.ID{1})
	if got := accountCopy(r); len(got) != 0 {
		t.Fatalf("empty log: %d entries", len(got))
	}
	_, out, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{1}, 32), Storage: logs.StorageHardware,
		Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	l, err := logs.ReplayAccount(out.Account[0].Log.ID, out.Account)
	if err != nil {
		t.Fatal(err)
	}
	r = &LogReplica{l: l}
	size := 0
	for _, e := range out.Account {
		size += len(e.Encode())
	}
	copyLimit = size
	if got := accountCopy(r); len(got) != len(out.Account) {
		t.Fatalf("exactly the limit: %d of %d entries", len(got), len(out.Account))
	}
	if _, err := DecodeState((&ClientState{V: stateVersion, Joined: JoinedGenesis, Status: StatusConfirmed,
		AccountLog: accountCopy(r)}).Encode()); err != nil {
		t.Fatalf("a copy of exactly the limit: %v", err)
	}
	copyLimit = size - 1
	if got := accountCopy(r); got != nil {
		t.Fatalf("beyond the limit: %d entries", len(got))
	}
	copyLimit = size
	big := (&ClientState{V: stateVersion, Joined: JoinedGenesis, Status: StatusConfirmed, AccountLog: accountCopy(r)}).Encode()
	copyLimit = size - 1
	if _, err := DecodeState(big); !errors.Is(err, ErrState) {
		t.Fatalf("a stored copy beyond the limit: %v", err)
	}
	entries := [][]byte{make([]byte, 10), make([]byte, 6)}
	copyLimit = 16
	if !copySize(entries) {
		t.Fatal("exactly the limit refused")
	}
	copyLimit = 15
	if copySize(entries) {
		t.Fatal("beyond the limit accepted")
	}
}

// TestKeptResolverOrg: an org of the kept branch must have the genesis the vault names (PN-4).
func TestKeptResolverOrg(t *testing.T) {
	o := logs.NewOrgLog(logs.ID{1}, keptResolver{})
	r := keptResolver{orgs: map[ID]*logs.OrgLog{{1}: o}}
	if _, err := r.Org(logs.OrgRef{Org: logs.ID{1}, Genesis: logs.Hash{1}}); !errors.Is(err, crypto.ErrKeyChanged) {
		t.Fatal(err)
	}
	if _, err := r.Org(logs.OrgRef{Org: logs.ID{2}}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

// TestCheckKept (07 CS-13a): the kept positions and the head marks of switches are sorted without duplicates.
func TestCheckKept(t *testing.T) {
	two := []HeadRef{{Vault: ID{2}}, {Vault: ID{1}}}
	hwms := []LogHWM{{ID: ID{2}}, {ID: ID{1}}}
	for name, s := range map[string]*ClientState{
		"switch heads": {Switches: []Switch{{Heads: two}}},
		"orgs":         {Kept: &Kept{Orgs: hwms}},
		"vaults":       {Kept: &Kept{Vaults: hwms}},
		"heads":        {Kept: &Kept{Heads: two}},
	} {
		if !errors.Is(checkKept(s), ErrState) {
			t.Errorf("%s accepted", name)
		}
	}
	if checkKept(&ClientState{Switches: []Switch{{Heads: two[1:]}}, Kept: &Kept{Heads: two[1:]}}) != nil {
		t.Fatal("sorted lists refused")
	}
	st := &ClientState{V: 1, Holder: ID{1}, Joined: JoinedGenesis, Status: StatusConfirmed,
		Logs: Logs{Orgs: []LogHWM{}, Vaults: []LogHWM{}}, Heads: []HeadState{}, Peers: []Pin{}, Orgs: []OrgPin{},
		Machines: []MachinePin{}, Gossip: []GossipSeen{}, Kept: &Kept{Orgs: hwms}}
	if _, err := DecodeState(st.Encode()); !errors.Is(err, ErrState) {
		t.Fatal("a state with unsorted kept positions decoded")
	}
}

// TestAcceptedBlobs: a triple whose blob the server withheld gets no entry (a nil entry would count as held and never
// be fetched again).
func TestAcceptedBlobs(t *testing.T) {
	held, withheld := items.Hash{1}, items.Hash{2}
	got := acceptedBlobs([]items.Triple{{Blob: held}, {Blob: withheld}}, items.BlobMap{held: []byte("b")})
	if len(got) != 1 || string(got[held]) != "b" {
		t.Fatalf("blobs %v", got)
	}
}
