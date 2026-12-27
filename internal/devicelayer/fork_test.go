package devicelayer

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// removedFork is a forkWorld in which the device's own branch removed the recovery authority gone.
func (w *world) removedFork() (ghost *account.Device, ge *sync.Engine, gone logs.ID) {
	w.t.Helper()
	ghost, ge = w.forkWorld(func() (*account.Output, error) {
		out, id := w.removal()
		gone = id
		return out, nil
	})
	return ghost, ge, gone
}

// saving makes the session keep what it saves, and fail at the failAt-th time.
func saving(s *Session, failAt int) *[]*account.Saved {
	kept := &[]*account.Saved{}
	s.SaveAs = func(v *account.Saved) error {
		if len(*kept)+1 == failAt {
			return errInjected
		}
		*kept = append(*kept, v)
		return nil
	}
	return kept
}

// TestAcceptFork (03 FR-5, 07 CS-11): the device follows the served branch only when it resolves the fork and the user agrees.
// What its own branch removed is stored as distrusted before the switch.
func TestAcceptFork(t *testing.T) {
	w := newWorld(t)
	_, _, err := w.session().AccountFork(w.ctx)
	if !errors.Is(err, sync.ErrInvalid) {
		t.Fatalf("no fork: %v", err)
	}
	ghost, ge, gone := w.removedFork()
	s := w.session()
	yes := func(sync.Fork) bool { return true }
	f, resolved, err := s.AccountFork(w.ctx)
	must(t, err)
	if resolved || f.Own.Type == f.Served.Type || f.Keep[len(f.Keep)-1].Hash() != ghost.Log().Head().Hash {
		t.Fatalf("resolved %v, fork %+v", resolved, f)
	}
	if err := s.AcceptFork(w.ctx, yes); !errors.Is(err, logs.ErrFork) {
		t.Fatalf("nobody resolved it: %v", err)
	}
	r, err := ge.PrepareResolution(w.ctx, ghost, w.d.Log().Entries())
	must(t, err)
	out, err := ghost.ResolveFork(r.Params(w.codes[1], nil))
	must(t, err)
	must(t, ge.PublishResolution(w.ctx, r, out))
	if _, resolved, err = s.AccountFork(w.ctx); err != nil || !resolved {
		t.Fatalf("resolved %v: %v", resolved, err)
	}

	own := w.d.Log().Head()
	kept := saving(s, 0)
	if err := s.AcceptFork(w.ctx, func(sync.Fork) bool { return false }); !errors.Is(err, sync.ErrDeclined) || len(*kept) != 0 {
		t.Fatalf("declined: %v, %d saves", err, len(*kept))
	}
	saving(s, 1)
	if err := s.AcceptFork(w.ctx, yes); !errors.Is(err, errInjected) || w.d.Log().Head() != own {
		t.Fatalf("the distrust is not stored: %v", err)
	}
	w.withTransparency(failingTree{w.srv.Session(w.d.Log().Account())})
	s = w.session()
	kept = saving(s, 0)
	must(t, s.AcceptFork(w.ctx, yes))
	a, _ := ghost.Log().Authority(gone)
	if len(*kept) != 2 || !slices.Contains((*kept)[0].Distrust, a.Kid()) || w.d.Log().Head() != ghost.Log().Head() {
		t.Fatalf("%d saves, distrusted before the switch %v", len(*kept), (*kept)[0].Distrust)
	}
	if len(w.notices) != 1 {
		t.Fatalf("notices %v", w.notices)
	}
}

// TestAcceptForkSaved: a switch that the device record does not hold is an error; one that it holds says nothing.
func TestAcceptForkSaved(t *testing.T) {
	for failAt, want := range map[int]error{2: errInjected, 0: nil} {
		w := newWorld(t)
		ghost, ge, _ := w.removedFork()
		r, err := ge.PrepareResolution(w.ctx, ghost, w.d.Log().Entries())
		must(t, err)
		out, err := ghost.ResolveFork(r.Params(w.codes[1], nil))
		must(t, err)
		must(t, ge.PublishResolution(w.ctx, r, out))
		s := w.session()
		saving(s, failAt)
		if err := s.AcceptFork(w.ctx, func(sync.Fork) bool { return true }); !errors.Is(err, want) || len(w.notices) != 0 {
			t.Fatalf("%v, notices %v", err, w.notices)
		}
	}
}

// TestResolveFork (05 §5): the resolution removes what the user chose and what the abandoned branch had removed, and names both.
func TestResolveFork(t *testing.T) {
	w := newWorld(t)
	texts, more, err := w.d.AddRecoveryCodes()
	must(t, err)
	must(t, w.eng.Publish(w.ctx, more))
	before, _ := w.removal() // both versions know it: not removed by the resolution
	must(t, w.eng.Publish(w.ctx, before))
	ghost, _, gone := w.removedFork()
	other, code := ghost.Authority(), texts[0]
	r, err := w.eng.PrepareResolution(w.ctx, w.d, nil)
	must(t, err)
	s := w.session()
	saving(s, 1)
	if _, err := s.ResolveFork(w.ctx, r, code, []logs.ID{other}); !errors.Is(err, errInjected) || len(w.d.Pending()) != 0 {
		t.Fatalf("the distrust is not stored: %v", err)
	}
	kept := saving(s, 0)
	if _, err := s.ResolveFork(w.ctx, r, "wrong", nil); !errors.Is(err, account.ErrCode) || len(*kept) != 1 {
		t.Fatalf("a wrong code: %v, %d saves", err, len(*kept))
	}
	removed, err := s.ResolveFork(w.ctx, r, code, []logs.ID{other})
	must(t, err)
	if len(removed) != 2 || len(w.tr.revoked) != 2 || !slices.Contains(removed, gone) || !slices.Contains(removed, other) ||
		!slices.Contains(w.tr.revoked, gone) || !slices.Contains(w.tr.revoked, other) {
		t.Fatalf("removed %v, revoked %v, want %v and %v", removed, w.tr.revoked, gone, other)
	}
	if n := len((*kept)[0].Distrust); n != 2 {
		t.Fatalf("%d distrusted keys", n)
	}

	w = newWorld(t)
	_, _, _ = w.removedFork()
	r, err = w.eng.PrepareResolution(w.ctx, w.d, nil)
	must(t, err)
	w.tr.fail["AppendLog"] = errInjected
	if _, err := w.session().ResolveFork(w.ctx, r, w.codes[1], nil); !errors.Is(err, errInjected) {
		t.Fatalf("not uploaded: %v", err)
	}
}

// TestMergeKids (07 CS-11): the record holds each key once, in order.
func TestMergeKids(t *testing.T) {
	a, b, c := crypto.Kid{1}, crypto.Kid{2}, crypto.Kid{3}
	if got := mergeKids([]crypto.Kid{c, a}, []crypto.Kid{b, a}); !slices.Equal(got, []crypto.Kid{a, b, c}) {
		t.Fatalf("%v", got)
	}
}

// TestCheckMarkCopy (03 FR-2): a served log that ends before the mark is a fork if it parts from the copy of the device's branch.
func TestCheckMarkCopy(t *testing.T) {
	w := newWorld(t)
	ghost, _, _ := w.removedFork()
	st := w.eng.State()
	if err := CheckMark(st, ghost.Log()); !errors.Is(err, sync.ErrFork) {
		t.Fatalf("another branch: %v", err)
	}
	l, err := logs.ReplayAccount(w.d.Log().Account(), w.d.Log().Entries()[:w.d.Log().Len()-1])
	must(t, err)
	if err := CheckMark(st, l); !errors.Is(err, sync.ErrRollback) || errors.Is(err, sync.ErrFork) {
		t.Fatalf("a part of the own branch: %v", err)
	}
	st.AccountLog = nil
	if err := CheckMark(st, ghost.Log()); !errors.Is(err, sync.ErrRollback) {
		t.Fatalf("without a copy: %v", err)
	}
}

// TestWriteEvidence (20 CL-5): the file has both checkpoints and the proof that sets them against each other.
func TestWriteEvidence(t *testing.T) {
	var b bytes.Buffer
	must(t, WriteEvidence(&b, &sync.Evidence{LogKey: "k", Small: []byte("small"), Large: []byte("large"), Root: tlog.Hash{1},
		Proof: []tlog.Hash{{2}, {3}}}))
	var got struct {
		LogKey string   `json:"log_key"`
		Small  string   `json:"small"`
		Large  string   `json:"large"`
		Root   []byte   `json:"root_in_large"`
		Proof  [][]byte `json:"consistency_proof"`
	}
	must(t, json.Unmarshal(b.Bytes(), &got))
	if got.LogKey != "k" || got.Small != "small" || got.Large != "large" || got.Root[0] != 1 || len(got.Proof) != 2 ||
		got.Proof[0][0] != 2 || got.Proof[1][0] != 3 || !bytes.Contains(b.Bytes(), []byte("\n  \"small\"")) {
		t.Fatalf("%s", b.Bytes())
	}
	r, full := io.Pipe()
	must(t, r.CloseWithError(errInjected))
	if err := WriteEvidence(full, &sync.Evidence{}); !errors.Is(err, errInjected) {
		t.Fatalf("not written: %v", err)
	}
}
