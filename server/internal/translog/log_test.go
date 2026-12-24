package translog

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
)

// TestAdd (TL-14): a record is stored as a whole, only over a signed prefix of the tree with a valid line of every
// key of a listed co-signer and times within CO-2 and TL-15, and only if it is newer.
func TestAdd(t *testing.T) {
	const name = "a.example/w"
	p := newPushWitness(t, name, 1)
	w := newWorld(t, p)
	w.grow(3)
	head := func() tlog.Checkpoint {
		t.Helper()
		h, err := w.log.Head(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	at3 := head()
	w.grow(2)
	at5 := head()
	ed, ml := p.keys[0], p.keys[1]
	other := signerOf(t, name, crypto.NoteCosignEd25519, 50)
	stranger := signerOf(t, testOrigin, crypto.NoteEd25519, 9)
	const at = 1_800_000_000 // the world's clock
	fork, beyond, origin := at5, at5, at5
	fork.Root[0] ^= 1
	beyond.Size++
	origin.Origin = "vault.example.org/symbolon-tlog/2"
	apart := note(t, at5, at-301, w.key, ed)
	apart.Lines = append(apart.Lines, note(t, at5, at, ml).Lines...)
	forged := note(t, at5, at, w.key, ed, ml)
	forged.Lines[0].Sig = note(t, at3, at, w.key).Lines[0].Sig
	for label, tc := range map[string]struct {
		name string
		note []byte
	}{
		"unknown co-signer":     {"b.example/w", note(t, at5, at, w.key, ed, ml).Encode()},
		"no note":               {name, []byte("x")},
		"no log line":           {name, note(t, at5, at, ed, ml).Encode()},
		"another log key":       {name, note(t, at5, at, stranger, ed, ml).Encode()},
		"forged log line":       {name, forged.Encode()},
		"ML-DSA line missing":   {name, note(t, at5, at, w.key, ed).Encode()},
		"another Ed25519 key":   {name, note(t, at5, at, w.key, other, ml).Encode()},
		"601 seconds ahead":     {name, note(t, at5, at+601, w.key, ed, ml).Encode()},
		"the largest time":      {name, note(t, at5, 1<<63-1, w.key, ed, ml).Encode()},
		"lines 301 s apart":     {name, apart.Encode()},
		"another root":          {name, note(t, fork, at, w.key, ed, ml).Encode()},
		"beyond the tree":       {name, note(t, beyond, at, w.key, ed, ml).Encode()},
		"the empty tree":        {name, note(t, tlog.Checkpoint{Origin: testOrigin, Root: tlog.EmptyRoot()}, at, w.key, ed, ml).Encode()},
		"another origin (CP-1)": {name, note(t, origin, at, signerOf(t, origin.Origin, crypto.NoteEd25519, 1), ed, ml).Encode()},
	} {
		if stored, err := w.log.Add(w.ctx, tc.name, tc.note); !errors.Is(err, ErrInput) || stored {
			t.Errorf("%s: stored %v, %v", label, stored, err)
		}
	}
	for _, tc := range []struct {
		label  string
		c      tlog.Checkpoint
		at     uint64
		stored bool
	}{
		{"first", at3, at + 600, true},
		{"the same", at3, at + 600, false},
		{"earlier", at3, at, false},
		{"larger", at5, at, true},
		{"smaller", at3, at + 600, false},
		{"later", at5, at + 1, true},
	} {
		n := note(t, tc.c, tc.at, w.key, ed, ml)
		want := string(n.Encode())
		n.Lines = append(n.Lines, note(t, tc.c, tc.at, other).Lines...) // a line of no configured key is dropped
		stored, err := w.log.Add(w.ctx, name, n.Encode())
		if err != nil || stored != tc.stored {
			t.Fatalf("%s: stored %v, %v", tc.label, stored, err)
		}
		if r := w.record(name); stored && (string(r.Note) != want || r.Size != int64(tc.c.Size) || r.Time != int64(tc.at)) {
			t.Fatalf("%s: record of size %d at %d", tc.label, r.Size, r.Time)
		}
	}

	// A co-signer the operator no longer lists is not relayed, and without a log key there is nothing to co-sign.
	rs, err := New(Config{Store: w.st, Origin: testOrigin, Key: w.key}).Records(w.ctx)
	if err != nil || len(rs) != 0 {
		t.Fatalf("records %+v, %v", rs, err)
	}
	unsigned := New(Config{Store: w.st, Origin: testOrigin, Witnesses: w.log.cfg.Witnesses})
	if _, err := unsigned.Add(w.ctx, name, note(t, at5, at+2, w.key, ed, ml).Encode()); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	if w.log.LogKey() != vkey(w.key) || unsigned.LogKey() != "" || unsigned.Checkpoint() != nil || time.Since(unsigned.cfg.Now()) > time.Minute {
		t.Fatal("a log without a key")
	}
	w.exec("update app.tlog_tree set frontier = '{}'")
	if _, err := w.log.Add(w.ctx, name, note(t, at5, at+2, w.key, ed, ml).Encode()); err == nil || errors.Is(err, ErrInput) {
		t.Fatalf("corrupt tree: %v", err)
	}
}

// TestProofBounds: sizes no proof exists for; the first two are refused before anything is read (the store is nil).
func TestProofBounds(t *testing.T) {
	w := newWorld(t)
	w.grow(2)
	if _, err := w.log.Proof(w.ctx, 1, 3); !errors.Is(err, ErrInput) {
		t.Errorf("beyond the tree: %v", err)
	}
	for _, r := range [][2]uint64{{0, 1}, {3, 2}} {
		if _, err := (&Log{}).Proof(t.Context(), r[0], r[1]); !errors.Is(err, ErrInput) {
			t.Errorf("%d: %v", r, err)
		}
	}
}

// TestParseWitnesses: SYMBOLON_WITNESSES names up to 8 co-signers with different names and keys (CO-1).
func TestParseWitnesses(t *testing.T) {
	ed := func(name string, seed byte) string { return vkey(signerOf(t, name, crypto.NoteCosignEd25519, seed)) }
	ml := vkey(signerOf(t, "a", crypto.NoteCosignMLDSA44, 100))
	var many []string
	for i := range byte(9) {
		many = append(many, ed(string('a'+rune(i)), i+1))
	}
	for name, tc := range map[string]struct {
		v    string
		urls []string // one per witness
		ok   bool
	}{
		"unset":               {"", nil, true},
		"one key":             {ed("a", 1), []string{""}, true},
		"both keys and a URL": {ed("a", 1) + " " + ml + " https://w.example/x/", []string{"https://w.example/x"}, true},
		"two":                 {" " + ed("a", 1) + " https://w.example:8443 ,, " + ed("b", 2), []string{"https://w.example:8443", ""}, true},
		"eight":               {strings.Join(many[:8], ","), make([]string, 8), true},
		"nine":                {strings.Join(many, ","), nil, false},
		"a kid of before":     {strings.Repeat("ab", 32), nil, false},
		"only a URL":          {"https://w.example", nil, false},
		"URL first":           {"https://w.example " + ed("a", 1), nil, false},
		"http":                {ed("a", 1) + " http://w.example", nil, false},
		"URL without host":    {ed("a", 1) + " https://:1", nil, false},
		"broken URL":          {ed("a", 1) + " https://w.example/%", nil, false},
		"user info":           {ed("a", 1) + " https://u@w.example", nil, false},
		"query":               {ed("a", 1) + " https://w.example/?x", nil, false},
		"same key twice":      {ed("a", 1) + "," + ed("b", 1), nil, false},
		"keys of two names":   {ed("a", 1) + " " + ed("b", 2), nil, false},
	} {
		ws, err := ParseWitnesses(tc.v)
		if (err == nil) != tc.ok || !tc.ok && !errors.Is(err, ErrWitnesses) || len(ws) != len(tc.urls) {
			t.Errorf("%s: %d witnesses, %v", name, len(ws), err)
			continue
		}
		for i, w := range ws {
			if w.URL != tc.urls[i] {
				t.Errorf("%s: URL %q", name, w.URL)
			}
		}
	}
}
