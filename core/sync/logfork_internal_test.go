package sync

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// logStub serves crafted log entries (GetLog only).
type logStub struct {
	Transport
	logs map[logs.LogID][][]byte
	err  error
}

func (s *logStub) GetLog(_ context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.logs[id][from:], nil
}

var stubKey = crypto.GenerateAuthorityKeys()

// craft returns entries of a log after prefix, with the given types, each signed (formally) by account at the
// position {0, Hash{at}} of its log (another entry than any genesis: a position of an abandoned branch).
func craft(t *testing.T, id logs.LogID, prefix []*logs.Entry, account ID, at uint64, types ...string) []*logs.Entry {
	t.Helper()
	out := append([]*logs.Entry{}, prefix...)
	for _, typ := range types {
		var prev *logs.Hash
		if n := len(out); n > 0 {
			h := out[n-1].Hash()
			prev = &h
		}
		en, err := logs.NewEntry(logs.Draft{Log: id, Seq: uint64(len(out)), Prev: prev, Type: typ, Body: logs.AnchorBody{},
			Signers: []logs.Signer{{Account: account, Ref: LogRef{Seq: 0, Hash: Hash{byte(at)}}}}})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, en.Sign(stubKey))
	}
	return out
}

func encodeAll(es []*logs.Entry) [][]byte {
	out := make([][]byte, 0, len(es))
	for _, e := range es {
		out = append(out, e.Encode())
	}
	return out
}

// ownLog returns the account log of a new account (its genesis).
func ownLog(t *testing.T) *logs.AccountLog {
	t.Helper()
	_, out, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{1}, 32), Storage: logs.StorageHardware,
		Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	l, err := logs.ReplayAccount(out.Account[0].Log.ID, out.Account)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func stubEngine(t *testing.T, own *logs.AccountLog, s *logStub) (*Engine, *ClientState) {
	t.Helper()
	e, err := Open(Config{Transport: s, Store: NewMemStore(), StateKey: bytes.Repeat([]byte{1}, 32),
		Account: &LogReplica{l: own}, Holder: ID{9}, Server: "https://vault.example.org", Joined: JoinedGenesis,
		Status: StatusConfirmed, Now: func() uint64 { return 1 }})
	if err != nil {
		t.Fatal(err)
	}
	w := e.st.clone()
	e.call = &call{ctx: context.Background(), w: w, fetched: map[ID]bool{}, orgs: map[ID]bool{}}
	return e, w
}

// TestDropOwn (03 FR-9): when a sync drops a copy's suffix and when it does not.
func TestDropOwn(t *testing.T) {
	ol := ownLog(t)
	own, other := ol.Account(), ID{2}
	vid := logs.LogID{Kind: logs.KindVault, ID: ID{5}}
	oid := logs.LogID{Kind: logs.KindOrg, ID: ID{6}}
	prefix := craft(t, vid, nil, other, 0, logs.TypeGenesis, logs.TypeGrant, logs.TypeAnchor)
	served := craft(t, vid, prefix, other, 0, logs.TypeAnchor)
	mine := craft(t, vid, prefix, own, 7, logs.TypeAnchor, logs.TypeRotate)
	ctx := context.Background()
	setup := func(copied []*logs.Entry, id logs.LogID, switched bool) (*Engine, *ClientState, *logStub) {
		s := &logStub{logs: map[logs.LogID][][]byte{id: encodeAll(served)}}
		e, w := stubEngine(t, ol, s)
		if switched {
			w.Switches = []Switch{{}}
		}
		if copied != nil {
			setMark(w, id, copied[len(copied)-1].Ref())
			setCopy(w, id, copied)
		}
		return e, w, s
	}
	for name, c := range map[string]struct {
		copied   []*logs.Entry
		switched bool
		fail     bool
	}{
		"no account switch": {mine, false, false},
		"no copy":           {nil, true, false},
		"no fork":           {served[1:], true, false},
		"before the copy":   {mine[4:], true, false},
		"other signer":      {craft(t, vid, prefix, other, 7, logs.TypeAnchor), true, false},
		"fetch fails":       {mine, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			e, w, s := setup(c.copied, vid, c.switched)
			if c.fail {
				s.err = errBoomInternal
			}
			dropped, err := e.dropOwn(ctx, w, vid)
			if dropped {
				t.Fatal("dropped")
			}
			if c.fail != (err != nil) {
				t.Fatalf("error %v", err)
			}
		})
	}
	// A switch of another log is no account switch.
	e, w, _ := setup(mine, vid, false)
	w.Switches = []Switch{{Log: &oid}}
	if dropped, err := e.dropOwn(ctx, w, vid); dropped || err != nil {
		t.Fatal("dropped after a log switch")
	}
	// The copy starts at the first own entry: the mark goes to the served entry before it, the copy goes.
	e, w, _ = setup(mine[3:], vid, true)
	e.vault(vid.ID).state = items.NewVaultState(items.ID(vid.ID))
	w.Heads = []HeadState{{Vault: vid.ID}}
	dropped, err := e.dropOwn(ctx, w, vid)
	if err != nil || !dropped {
		t.Fatalf("dropped %v, %v", dropped, err)
	}
	if markOf(w, vid) != prefix[2].Ref() || copyOf(w, vid) != nil || len(w.Heads) != 0 {
		t.Fatal("mark, copy or head state")
	}
	if len(e.call.drops) != 1 || e.call.drops[0] != (LogDrop{Log: vid, From: 3, Entries: 2}) {
		t.Fatalf("drops %+v", e.call.drops)
	}
	// An org log whose copy holds common entries before the own ones.
	orgPrefix := craft(t, oid, nil, other, 0, logs.TypeGenesis, logs.TypeAnchor)
	orgServed := craft(t, oid, orgPrefix, other, 0, logs.TypeAnchor)
	orgMine := craft(t, oid, orgPrefix, own, 7, logs.TypeAnchor, logs.TypeAddMember)
	e, w, s := setup(orgMine, oid, true)
	s.logs[oid] = encodeAll(orgServed)
	e.orgs[oid.ID] = logs.NewOrgLog(oid.ID, resolver{e})
	dropped, err = e.dropOwn(ctx, w, oid)
	if err != nil || !dropped {
		t.Fatalf("org: dropped %v, %v", dropped, err)
	}
	if got := copyOf(w, oid); len(got) != 2 || got[1].Ref() != markOf(w, oid) {
		t.Fatal("org copy")
	}
	if _, ok := e.orgs[oid.ID]; ok {
		t.Fatal("in-memory org copy kept")
	}
}

var errBoomInternal = errors.New("boom")

// TestDropAbandonedHeads (FR-10): the head state of a vault whose chain has an own author position on the
// abandoned branch goes; others stay.
func TestDropAbandonedHeads(t *testing.T) {
	ol := ownLog(t)
	own, other := ol.Account(), ID{2}
	e, w := stubEngine(t, ol, &logStub{})
	v1, v2 := ID{11}, ID{12}
	w.Heads = []HeadState{
		{Vault: v1, Authors: []items.AuthorSeq{{Account: items.ID(other), Seq: 9}, {Account: items.ID(own), Seq: 4}}},
		{Vault: v2, Authors: []items.AuthorSeq{{Account: items.ID(own), Seq: 5}}},
	}
	e.dropAbandonedHeads(w, own, 5)
	if len(w.Heads) != 1 || w.Heads[0].Vault != v1 {
		t.Fatalf("heads %+v", w.Heads)
	}
}

// TestLogCopies (07 CS-16): the tail kept per log, the shared bound, and the checks of a stored copy.
func TestLogCopies(t *testing.T) {
	defer func(n int) { logCopyLimit = n }(logCopyLimit)
	vid := logs.LogID{Kind: logs.KindVault, ID: ID{5}}
	oid := logs.LogID{Kind: logs.KindOrg, ID: ID{6}}
	long := craft(t, vid, nil, ID{1}, 0, make([]string, CopyTail+2)...)
	w := &ClientState{}
	setMark(w, vid, long[len(long)-1].Ref())
	setCopy(w, vid, long)
	if got := copyOf(w, vid); len(got) != CopyTail || got[0].Seq != 2 {
		t.Fatalf("tail: %d entries", len(got))
	}
	short := craft(t, oid, nil, ID{1}, 0, "a", "b", "c")
	setMark(w, oid, short[2].Ref())
	setCopy(w, oid, short)
	if err := checkCopies(w); err != nil {
		t.Fatal(err)
	}
	// The shared bound: the larger copy loses its oldest entries, the other one stays whole.
	small := copySizeOf(w.Copies[0])
	size := small
	for _, b := range w.Copies[1].Entries[CopyTail-4:] {
		size += len(b)
	}
	logCopyLimit = size
	w.Copies = fitCopies(w.Copies)
	if len(w.Copies) != 2 || copySizeOf(w.Copies[0]) != small || len(w.Copies[1].Entries) != 4 {
		t.Fatalf("fit: %d copies", len(w.Copies))
	}
	if err := checkCopies(w); err != nil {
		t.Fatal(err)
	}
	// One entry too large for the bound costs only its own log the copy.
	big := append([]LogCopy{{Log: vid, Entries: [][]byte{make([]byte, size+1)}}}, w.Copies[0])
	if got := fitCopies(big); len(got) != 1 || got[0].Log != oid || len(got[0].Entries) != 3 {
		t.Fatalf("large entry: %d copies", len(got))
	}
	logCopyLimit = size - 1
	if checkCopies(w) == nil {
		t.Fatal("copies beyond the bound accepted")
	}
	logCopyLimit = 0
	if got := fitCopies(append([]LogCopy{}, w.Copies...)); len(got) != 0 {
		t.Fatal("empty copies kept")
	}
	logCopyLimit = MaxLogCopies
	// keepCopies drops a copy whose mark moved without entries.
	k := w.clone()
	setMark(k, oid, LogRef{Seq: 9, Hash: Hash{1}})
	keepCopies(k)
	if len(k.Copies) != 1 || k.Copies[0].Log != vid {
		t.Fatal("keepCopies")
	}
	// setMark of an org log leaves the vault marks alone.
	if len(k.Logs.Vaults) != 1 {
		t.Fatal("setMark")
	}
	// setCopy keeps the copies within the bound.
	logCopyLimit = size
	f := &ClientState{}
	setMark(f, oid, short[2].Ref())
	setCopy(f, oid, short)
	setMark(f, vid, long[len(long)-1].Ref())
	setCopy(f, vid, long)
	if copiesSize(f.Copies) > logCopyLimit {
		t.Fatal("setCopy beyond the bound")
	}
	logCopyLimit = MaxLogCopies

	noPrev := *short[1]
	noPrev.Prev = nil
	badPrev := *short[1]
	h := Hash{3}
	badPrev.Prev = &h
	gap := *short[2]
	gap.Seq = 5
	other := craft(t, logs.LogID{Kind: logs.KindOrg, ID: ID{7}}, nil, ID{1}, 0, "a")
	acctID := logs.LogID{Kind: logs.KindAccount, ID: ID{6}}
	acctLog := craft(t, acctID, nil, ID{1}, 0, "a", "b")
	unknown := logs.LogID{Kind: "unknown", ID: ID{6}}
	repeat := *short[2]
	repeat.Seq = 1
	// bad returns a state whose only copy (of log id, with the mark at its last entry) has entries es.
	bad := func(id logs.LogID, es []*logs.Entry) *ClientState {
		c := &ClientState{Copies: []LogCopy{{Log: id, Entries: encodeAll(es)}}}
		if len(es) > 0 {
			setMark(c, id, es[len(es)-1].Ref())
		}
		return c
	}
	second := w.clone()
	second.Copies[1].Entries = encodeAll([]*logs.Entry{short[0], &gap})
	for name, c := range map[string]*ClientState{
		"order": func() *ClientState {
			c := w.clone()
			c.Copies[0], c.Copies[1] = c.Copies[1], c.Copies[0]
			return c
		}(),
		"kind":        bad(unknown, craft(t, unknown, nil, ID{1}, 0, "a")),
		"unpinned":    bad(acctID, acctLog),
		"empty":       {Copies: []LogCopy{{Log: oid}}},
		"too long":    bad(vid, long[1:]),
		"undecodable": {Copies: []LogCopy{{Log: oid, Entries: [][]byte{{0xff}}}}},
		"other log":   bad(oid, other),
		"gap":         bad(oid, []*logs.Entry{short[0], short[1], &gap}),
		"repeat":      bad(oid, []*logs.Entry{short[0], short[1], &repeat}),
		"no prev":     bad(oid, []*logs.Entry{short[0], &noPrev}),
		"other prev":  bad(oid, []*logs.Entry{short[0], &badPrev}),
		"not at mark": func() *ClientState { c := bad(oid, short); setMark(c, oid, short[1].Ref()); return c }(),
		"second copy": second,
	} {
		if err := checkCopies(c); !errors.Is(err, ErrState) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The copy of a pinned account's log ends at the pin's seen position (03 FR-12).
	pinned := &ClientState{Peers: []Pin{{Account: logs.AccountRef{Account: acctID.ID}, State: PinSeen,
		Seen: acctLog[1].Ref()}}, Copies: []LogCopy{{Log: acctID, Entries: encodeAll(acctLog)}}}
	if err := checkCopies(pinned); err != nil {
		t.Fatalf("a pinned account's copy: %v", err)
	}
	pinned.Peers[0].Seen = acctLog[0].Ref()
	if err := checkCopies(pinned); !errors.Is(err, ErrState) {
		t.Fatalf("a copy beyond the pin: %v", err)
	}
	st := &ClientState{V: stateVersion, Joined: JoinedGenesis, Status: StatusConfirmed,
		Copies: []LogCopy{{Log: oid, Entries: encodeAll(short)}}}
	if _, err := DecodeState(st.Encode()); !errors.Is(err, ErrState) {
		t.Fatalf("a copy without a mark: %v", err)
	}
}

// TestKeepCopies (CS-16): an operation that moves a mark without entries (handover, gossip) drops that copy before
// the state is written, so a stored copy always ends at its mark.
func TestKeepCopies(t *testing.T) {
	ol := ownLog(t)
	vid := logs.LogID{Kind: logs.KindVault, ID: ID{5}}
	es := craft(t, vid, nil, ID{2}, 0, logs.TypeGenesis, logs.TypeAnchor)
	e, _ := stubEngine(t, ol, &logStub{})
	e.call = nil
	if err := e.run(context.Background(), func(w *ClientState) error {
		setMark(w, vid, es[1].Ref())
		setCopy(w, vid, es)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(e.st.Copies) != 1 {
		t.Fatal("copy not kept")
	}
	if err := e.run(context.Background(), func(w *ClientState) error {
		setMark(w, vid, LogRef{Seq: 7, Hash: Hash{1}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(e.st.Copies) != 0 {
		t.Fatal("a copy that no longer ends at its mark was written")
	}
}

// appendStub fails the appends whose number (from 1) is in fail and counts the calls.
type appendStub struct {
	fail  map[int]error
	calls int
}

func (s *appendStub) Append(*logs.Entry) error {
	s.calls++
	return s.fail[s.calls]
}

// TestStagedKeepsFirstFailure: after a failed append the scratch copy takes no further entry, so a later entry
// that would fit the unchanged copy cannot clear or replace the first failure.
func TestStagedKeepsFirstFailure(t *testing.T) {
	first := errors.New("first")
	sc := &appendStub{fail: map[int]error{1: first}}
	s := &staged{scratch: sc}
	a, b := &logs.Entry{}, &logs.Entry{}
	if s.add(a) != a || s.add(b) != b {
		t.Fatal("add returns its entry")
	}
	if s.err != first || sc.calls != 1 || len(s.entries) != 2 {
		t.Fatalf("err %v, %d appends, %d entries", s.err, sc.calls, len(s.entries))
	}
}

// TestOpenReleaseErrors (12 EA-24): openRelease reports every release it cannot attribute to the listed trustee at
// its index: an index outside 1…n, a trustee log that PeerLog refuses (the own account), a log of another genesis
// than the listed one.
func TestOpenReleaseErrors(t *testing.T) {
	peer := ownLog(t)
	s := &logStub{logs: map[logs.LogID][][]byte{accountLog(peer.Account()): encodeAll(peer.Entries())}}
	own := ownLog(t)
	e, _ := stubEngine(t, own, s)
	e.call = nil
	other := peer.Ref()
	other.Genesis[0] ^= 1
	p := &logs.EmergencyParams{Trustees: []logs.AccountRef{other, own.Ref()}}
	req := &emergency.Request{}
	for i, c := range []struct {
		index uint64
		want  error
	}{{0, emergency.ErrEnvelope}, {3, emergency.ErrEnvelope}, {1, emergency.ErrEnvelope}, {2, ErrInvalid}} {
		share, err := e.openRelease(context.Background(), nil, req, p, EmergencyRelease{Index: c.index})
		if !errors.Is(err, c.want) || len(share.Y) != 0 {
			t.Fatalf("%d: %v, %+v", i, err, share)
		}
	}
	// the listed genesis: the log is attributed, the envelope (empty here) does not open
	p.Trustees[0] = peer.Ref()
	if _, err := e.openRelease(context.Background(), nil, req, p, EmergencyRelease{Index: 1}); !errors.Is(err,
		emergency.ErrEnvelope) {
		t.Fatal(err)
	}
}

// TestSwitchedLogs (03 FR-9, FR-12): the own log after an own switch, the current log of a moved pin, nothing for a
// vault or org switch or a pinned account whose log cannot be fetched.
func TestSwitchedLogs(t *testing.T) {
	ol, peer, broken := ownLog(t), ownLog(t), ownLog(t)
	pid, bid := accountLog(peer.Account()), accountLog(broken.Account())
	vid := logs.LogID{Kind: logs.KindVault, ID: ID{5}}
	s := &logStub{logs: map[logs.LogID][][]byte{pid: encodeAll(peer.Entries()), bid: encodeAll(peer.Entries())}}
	e, w := stubEngine(t, ol, s)
	w.Switches = []Switch{{Log: &vid}, {Log: &pid}, {Log: &bid}}
	got := e.switchedLogs(w)
	if len(got) != 1 || got[peer.Account()] == nil {
		t.Fatalf("switched %v", got)
	}
	w.Switches = append(w.Switches, Switch{})
	if got := e.switchedLogs(w); len(got) != 2 || got[ol.Account()] != ol {
		t.Fatalf("with the own switch %v", got)
	}
}

// TestNewestSwitch (20 TL-7a): the newest switch of a log, the own account log being nil.
func TestNewestSwitch(t *testing.T) {
	a, b := accountLog(ID{1}), accountLog(ID{2})
	sws := []Switch{{Log: &a, At: 1}, {At: 2}, {Log: &b, At: 3}, {Log: &a, At: 4}}
	for _, c := range []struct {
		log *logs.LogID
		at  uint64
	}{{&a, 4}, {nil, 2}, {&b, 3}} {
		if sw, ok := newestSwitch(sws, c.log); !ok || sw.At != c.at {
			t.Fatalf("%v: %+v %v", c.log, sw, ok)
		}
	}
	other := accountLog(ID{3})
	if _, ok := newestSwitch(sws[:3], &other); ok {
		t.Fatal("found a switch of another log")
	}
}

// TestMovePin (03 FR-12, FR-10): moving a pin sets its position, the copy, the in-memory copy and the switch record
// and drops the head states the account wrote on the abandoned branch.
func TestMovePin(t *testing.T) {
	ol, peer := ownLog(t), ownLog(t)
	e, w := stubEngine(t, ol, &logStub{})
	id := peer.Account()
	w.Peers = []Pin{{Account: peer.Ref(), State: PinVerified}}
	w.Heads = []HeadState{{Vault: ID{11}, Authors: []items.AuthorSeq{{Account: items.ID(id), Seq: 0}}}}
	res := logs.Resolution{Abandoned: LogRef{Seq: 0, Hash: Hash{1}}, Resolve: peer.Head()}
	e.movePin(w, id, peer, res)
	p, _ := lookup(w.Peers, id[:], pinKey)
	if p.Seen != peer.Head() || p.State != PinVerified || len(w.Heads) != 0 || e.peers[id].Log() != peer {
		t.Fatalf("pin %+v, heads %d", p, len(w.Heads))
	}
	if c := copyOf(w, accountLog(id)); len(c) != int(peer.Len()) {
		t.Fatalf("copy %d entries", len(c))
	}
	if sw := w.Switches[0]; sw.Abandoned != res.Abandoned || sw.Resolve != res.Resolve || *sw.Log != accountLog(id) {
		t.Fatalf("switch %+v", sw)
	}
}
