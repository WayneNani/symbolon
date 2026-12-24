package sync

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestContest (05 RV-9): who got ahead of an operation. Only an end that moved after a lost race has an author to name,
// and each is named once.
func TestContest(t *testing.T) {
	end := func(seq uint64, author byte) chainEnd {
		return chainEnd{bound: logs.BindHead(logs.HeadRef{Seq: seq}), author: ID{author}}
	}
	c := &contest{}
	for i, s := range []struct {
		lost int
		end  chainEnd
		want []ID
	}{
		{0, end(1, 1), nil},
		{0, end(1, 1), nil},
		{1, end(1, 1), nil}, // the log moved, not the chain
		{2, end(2, 2), []ID{{2}}},
		{3, end(2, 3), []ID{{2}}},
		{4, end(2, 2), []ID{{2}}},
		{4, end(3, 2), []ID{{2}}},
		{5, end(4, 3), []ID{{2}, {3}}},
		{5, end(5, 0), []ID{{2}, {3}}},
		{5, end(5, 0), []ID{{2}, {3}}}, // the author of a chain that does not validate is not known
	} {
		c.lost = s.lost
		if c.saw(s.end); !slices.Equal(c.writers, s.want) {
			t.Fatalf("step %d: %v", i, c.writers)
		}
	}
}

// TestRepeatWithoutWriter: races for the log alone name nobody.
func TestRepeatWithoutWriter(t *testing.T) {
	n := 0
	err := repeat(func(*contest) error { n++; return ErrConflict })
	var race *RaceError
	if n != 1+maxLostRaces || !errors.Is(err, ErrConflict) || errors.As(err, &race) {
		t.Fatalf("%d attempts: %v", n, err)
	}
}

// ownResolver knows one account.
type ownResolver struct {
	logs.Resolver
	l *logs.AccountLog
}

func (r ownResolver) Account(ID) (*logs.AccountLog, error) { return r.l, nil }

// TestNeverLanded (07 section 2): only a follow-up for an envelope or a role whose entry lost its position in this log is
// dropped; one for the mirror goes by the log.
func TestNeverLanded(t *testing.T) {
	d, out, err := account.Create(account.Options{Platform: make([]byte, 32), Storage: logs.StorageHardware, Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	l, err := logs.ReplayVault(out.Vault[0].Log.ID, ownResolver{l: d.Log()}, out.Vault)
	if err != nil {
		t.Fatal(err)
	}
	lost := LogRef{Hash: Hash{1}}
	other := logs.LogID{Kind: logs.KindVault, ID: ID{5}}
	for _, tc := range []struct {
		f    Followup
		want bool
	}{
		{Followup{Log: l.ID(), Entry: lost, Kind: FollowEnvelope}, true},
		{Followup{Log: l.ID(), Entry: lastRef(l), Kind: FollowEnvelope}, false},
		{Followup{Log: l.ID(), Entry: LogRef{Seq: 9}, Kind: FollowEnvelope}, false},
		{Followup{Log: l.ID(), Entry: lost, Kind: FollowVaultMirror}, false},
		{Followup{Log: other, Entry: lost, Kind: FollowEnvelope}, false},
		{Followup{Log: other, Entry: lost, Kind: FollowVaultMirror}, false},
	} {
		if got := neverLanded(l, tc.f); got != tc.want {
			t.Errorf("%+v: %v", tc.f, got)
		}
	}
	for _, f := range []Followup{{Log: logs.LogID{Kind: logs.KindOrg}, Kind: FollowOrgMember},
		{Log: logs.LogID{Kind: logs.KindAccount}, Kind: FollowEnvelope}} {
		if ofMirror(f) {
			t.Errorf("%+v settles the mirror of a vault", f)
		}
	}
}

// forkedLog is a served branch with these entries.
type forkedLog struct {
	branchLog
	entries []*logs.Entry
}

func (f forkedLog) Entries() []*logs.Entry { return f.entries }

func (f forkedLog) Entry(seq uint64) (*logs.Entry, bool) {
	if seq >= uint64(len(f.entries)) {
		return nil, false
	}
	return f.entries[seq], true
}

// TestAgreed (03 FR-7): a resolution that starts over, or meets the end of the chain after the question, asks again for
// everything that the last question did not show, and for nothing else.
func TestAgreed(t *testing.T) {
	genesis := &logs.Entry{V: 1, Type: logs.TypeGenesis}
	b := forkedLog{entries: []*logs.Entry{genesis}}
	h := func(seq uint64) ForkHead { return ForkHead{Account: ID{1}, Seq: seq, Hash: Hash{byte(seq)}} }
	first := LogFork{ServedHead: genesis.Ref(), Readmitted: []ForkHead{h(1), h(2)}, StaleHeads: []ForkHead{h(2)},
		Stale: []logs.LogRef{{Seq: 1}}}
	for name, tc := range map[string]struct {
		now   func(f *LogFork)
		log   forkedLog
		asked int
	}{
		"the same":         {func(*LogFork) {}, b, 1},
		"less":             {func(f *LogFork) { f.Readmitted, f.StaleHeads, f.Stale = nil, nil, nil }, b, 1},
		"a head again":     {func(f *LogFork) { f.Readmitted = []ForkHead{h(3)} }, b, 2},
		"another head":     {func(f *LogFork) { f.Readmitted = []ForkHead{{Account: ID{1}, Seq: 1, Hash: Hash{9}}} }, b, 2},
		"a forged head":    {func(f *LogFork) { f.StaleHeads = []ForkHead{h(1)} }, b, 2},
		"a forged entry":   {func(f *LogFork) { f.Stale = []logs.LogRef{{Seq: 0}} }, b, 2},
		"an entry of them": {func(*LogFork) {}, forkedLog{entries: []*logs.Entry{genesis, {V: 1, Seq: 1}}}, 2},
		"both forged":      {func(f *LogFork) { f.StaleHeads, f.Stale = []ForkHead{h(1)}, []logs.LogRef{{Seq: 0}} }, b, 2},
	} {
		asked := 0
		r := &resolution{confirm: func(LogFork) bool { asked++; return true }}
		now := first
		tc.now(&now)
		if !r.agreed(first, b) || !r.agreed(now, tc.log) || asked != tc.asked {
			t.Errorf("%s: asked %d times", name, asked)
		}
	}
}
