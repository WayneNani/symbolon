package witness

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
)

const (
	origin = "vault.example.org/symbolon-tlog/1"
	server = "https://vault.example.org"
	name   = "witness.example.net/alice"
)

var (
	ctx     = context.Background()
	errBoom = errors.New("boom")
)

// fake is a server with a tree of its own whose answers a test can change.
type fake struct {
	t       *testing.T
	key     *crypto.NoteSigner
	tree    tlog.Tree
	edit    func(*tlog.Checkpoint) // before the signature
	served  func(*tlog.Served)     // after it
	proof   error
	add     error
	adding  func()
	proofs  int
	records []tlog.Record
}

func (f *fake) grow(n int) {
	f.t.Helper()
	for range n {
		size := f.tree.Size()
		f.tree.Append(tlog.LeafHash([]byte{byte(size), byte(size >> 8)}))
	}
}

func (f *fake) GetTreeHead(_ context.Context, o string) (tlog.Served, error) {
	if o != origin {
		f.t.Errorf("origin %q", o)
	}
	root, err := f.tree.Root(f.tree.Size())
	if err != nil {
		f.t.Fatal(err)
	}
	c := tlog.Checkpoint{Origin: origin, Size: f.tree.Size(), Root: root}
	if f.edit != nil {
		f.edit(&c)
	}
	l, err := tlog.Sign(f.key, c, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	foreign := tlog.Line{Name: "other", KeyID: l.KeyID, Sig: []byte{1}} // not co-signed or passed on
	s := tlog.Served{Checkpoint: tlog.Note{Checkpoint: c, Lines: []tlog.Line{l, foreign}}.Encode()}
	if f.served != nil {
		f.served(&s)
		if s.Checkpoint == nil && s.Size > 0 {
			return s, errBoom
		}
	}
	return s, nil
}

func (f *fake) GetConsistencyProof(_ context.Context, from, to uint64) ([]tlog.Hash, error) {
	f.proofs++
	if f.proof != nil {
		return nil, f.proof
	}
	return f.tree.ConsistencyProof(from, to)
}

func (f *fake) AddRecord(_ context.Context, r tlog.Record) (bool, error) {
	if f.adding != nil {
		f.adding()
	}
	if f.add != nil {
		return false, f.add
	}
	f.records = append(f.records, r)
	return true, nil
}

func logKey(t *testing.T, typ crypto.NoteKeyType) (*crypto.NoteSigner, string) {
	t.Helper()
	k, err := crypto.NewNoteSigner(origin, typ, bytes.Repeat([]byte{1}, crypto.NoteSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k, tlog.NewVerifierKey(k.Key()).String()
}

func setup(t *testing.T) (*fake, *Witness) {
	t.Helper()
	dir := t.TempDir()
	key, vkey := logKey(t, crypto.NoteEd25519)
	created, err := Init(dir, server, name, vkey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, server, name, vkey); !errors.Is(err, ErrExists) {
		t.Fatal("second init")
	}
	w := load(t, dir)
	if w.ServerURL() != server || w.Checkpoint() != (tlog.Checkpoint{Origin: origin, Root: tlog.EmptyRoot()}) ||
		!slices.Equal(w.VerifierKeys(), created.VerifierKeys()) {
		t.Fatalf("loaded %s %+v %v", w.ServerURL(), w.Checkpoint(), w.VerifierKeys())
	}
	f := &fake{t: t, key: key}
	w.Server, w.Now, w.Log = f, func() time.Time { return time.Unix(100, 0) }, slog.New(slog.NewTextHandler(io.Discard, nil))
	return f, w
}

func load(t *testing.T, dir string) *Witness {
	t.Helper()
	w, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// expect polls once and checks that the uploaded record counts under both keys at time at (CO-1, CO-2) and holds nothing
// but the line of the log key and theirs.
func expect(t *testing.T, f *fake, w *Witness, size uint64, at int64) {
	t.Helper()
	w.Now = func() time.Time { return time.Unix(at, 0) }
	if stored, err := w.Poll(ctx); err != nil || !stored {
		t.Fatalf("poll: %v %v", stored, err)
	}
	r := f.records[len(f.records)-1]
	n, err := tlog.ParseNote(r.Note, origin)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tlog.NewCosigner(name, w.VerifierKeys())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := n.CheckLog(tlog.NewVerifierKey(f.key.Key()))
	got, cerr := n.Cosigned(c, uint64(at))
	if err != nil || !signed || cerr != nil || got != uint64(at) || len(n.Lines) != 3 || r.Name != name || n.Size != size ||
		w.Checkpoint() != n.Checkpoint || load(t, w.dir).Checkpoint() != n.Checkpoint {
		t.Fatalf("record of %q: %s (%v, %v at %d)", r.Name, r.Note, err, cerr, got)
	}
}

func TestPoll(t *testing.T) {
	f, w := setup(t)
	f.grow(2)
	expect(t, f, w, 2, 100)
	f.grow(3)
	expect(t, f, w, 5, 100)
	expect(t, f, w, 5, 200) // the same again: a refresh with a later time
	if f.proofs != 1 {
		t.Fatalf("%d proofs: only a tree larger than a non-empty one needs one", f.proofs)
	}

	// Checkpoints that are not co-signed; the state stays. Only a signed tree that does not extend it is an alarm.
	before, count := w.Checkpoint(), len(f.records)
	smaller, err := f.tree.Root(4)
	if err != nil {
		t.Fatal(err)
	}
	f.grow(1)
	refuse := func(label string, want error, text string) {
		t.Helper()
		if _, err := w.Poll(ctx); !errors.Is(err, want) {
			t.Fatalf("%s: %v", label, err)
		}
		var buf bytes.Buffer
		w.Log = slog.New(slog.NewTextHandler(&buf, nil))
		w.round(ctx)
		if w.Checkpoint() != before || len(f.records) != count || !strings.Contains(buf.String(), text) {
			t.Fatalf("%s: checkpoint %+v, log %s", label, w.Checkpoint(), buf.String())
		}
	}
	for label, tc := range map[string]struct {
		edit func(*tlog.Checkpoint)
		want error
	}{
		"rollback":               {func(c *tlog.Checkpoint) { c.Size, c.Root = 4, smaller }, tlog.ErrRollback},
		"split at the same size": {func(c *tlog.Checkpoint) { c.Size = 5 }, tlog.ErrSplit},
		"split at a larger size": {func(c *tlog.Checkpoint) { c.Root[0] ^= 1 }, tlog.ErrSplit},
	} {
		f.edit = tc.edit
		refuse(label, tc.want, "ALARM")
	}
	f.edit = nil
	const warn = "level=WARN msg=\"poll failed\""
	f.served = func(s *tlog.Served) { s.Checkpoint = nil }
	refuse("no checkpoint", ErrUnsigned, warn)
	f.served = func(s *tlog.Served) { s.Checkpoint, s.Size = nil, 1 }
	refuse("no answer", errBoom, warn)
	f.served = func(s *tlog.Served) { s.Checkpoint = s.Checkpoint[1:] }
	refuse("another origin", tlog.ErrMalformed, warn)
	f.served = nil
	f.key, err = crypto.NewNoteSigner(origin, crypto.NoteEd25519, bytes.Repeat([]byte{2}, crypto.NoteSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	refuse("another log key", tlog.ErrSignature, warn)
	f.key, _ = logKey(t, crypto.NoteEd25519)
	f.proof = errBoom
	refuse("no proof", errBoom, warn)
	f.proof = nil
	now := w.Now
	w.Now = func() time.Time { return time.Unix(-1, 0) }
	if _, err := w.Poll(ctx); err == nil {
		t.Fatal("co-signed at a time that does not exist")
	}
	w.Now = now

	f.add = errBoom
	if _, err := w.Poll(ctx); !errors.Is(err, errBoom) || w.Checkpoint().Size != 6 {
		t.Fatalf("failed upload: %v, size %d", err, w.Checkpoint().Size)
	}
	f.add = nil
	var buf bytes.Buffer
	w.Log = slog.New(slog.NewTextHandler(&buf, nil))
	w.round(ctx)
	if !strings.Contains(buf.String(), "co-signed") {
		t.Fatalf("no info: %s", buf.String())
	}
}

// failWrites makes every write of the file name fail after it replaced the file, like a directory that does not sync.
func failWrites(t *testing.T, name string) {
	t.Helper()
	write := writeFile
	t.Cleanup(func() { writeFile = write })
	writeFile = func(path string, b []byte) error {
		if err := write(path, b); err != nil {
			return err
		}
		if filepath.Base(path) == name {
			return errBoom
		}
		return nil
	}
}

// TestStateBeforeCosignature (WI-2): the new state is stored before the co-signature leaves; when it may not survive a
// power failure, nothing is co-signed, and the next round stores it again and goes on.
func TestStateBeforeCosignature(t *testing.T) {
	f, w := setup(t)
	f.grow(1)
	t.Run("not durable", func(t *testing.T) {
		failWrites(t, StateFile)
		if _, err := w.Poll(ctx); !errors.Is(err, errBoom) {
			t.Fatal(err)
		}
		if len(f.records) != 0 || w.Checkpoint().Size != 0 {
			t.Fatalf("co-signed %d checkpoints, state %d", len(f.records), w.Checkpoint().Size)
		}
	})
	var stored uint64
	f.adding = func() { stored = load(t, w.dir).Checkpoint().Size }
	if _, err := w.Poll(ctx); err != nil || stored != 1 {
		t.Fatalf("state at the co-signature: size %d, %v", stored, err)
	}
}

func TestRun(t *testing.T) {
	f, w := setup(t)
	f.grow(1)
	c, cancel := context.WithCancel(ctx)
	tick, done := make(chan time.Time), make(chan struct{})
	go func() {
		w.Run(c, tick)
		close(done)
	}()
	tick <- time.Time{} // the first round is over
	tick <- time.Time{}
	cancel()
	<-done
	if len(f.records) < 2 {
		t.Fatalf("%d records", len(f.records))
	}
}

// TestInit: what Init refuses, before it writes a file.
func TestInit(t *testing.T) {
	_, good := logKey(t, crypto.NoteEd25519)
	_, cosigner := logKey(t, crypto.NoteCosignEd25519)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for label, tc := range map[string]struct {
		dir, name, key string
		want           error
	}{
		"no log key":            {t.TempDir(), name, "", ErrLogKey},
		"a co-signer's key":     {t.TempDir(), name, cosigner, ErrLogKey},
		"a name with a plus":    {t.TempDir(), "a+b", good, nil},
		"no name":               {t.TempDir(), "", good, nil},
		"a path below a file":   {filepath.Join(file, "x"), name, good, nil},
		"not a directory entry": {file, name, good, nil},
	} {
		if _, err := Init(tc.dir, server, tc.name, tc.key); err == nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", label, err)
		}
		if _, err := os.Stat(filepath.Join(tc.dir, KeyFile)); err == nil {
			t.Errorf("%s: a seed was written", label)
		}
	}
	failWrites(t, KeyFile)
	dir := t.TempDir()
	if _, err := Init(dir, server, name, good); !errors.Is(err, errBoom) {
		t.Fatalf("init without a stored seed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, StateFile)); err == nil {
		t.Fatal("a state without a seed")
	}
	failWrites(t, StateFile)
	if _, err := Init(t.TempDir(), server, name, good); !errors.Is(err, errBoom) {
		t.Fatalf("init without a stored state: %v", err)
	}
}

// TestLoadRefuses (WI-1): the seed and the state must both be there, be valid and belong together: a witness with
// another state would co-sign continuations of an old tree.
func TestLoadRefuses(t *testing.T) {
	_, w := setup(t)
	_, other := setup(t)
	info, err := os.Stat(filepath.Join(w.dir, KeyFile))
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != crypto.NoteSeedSize {
		t.Fatalf("seed file: %v", err)
	}
	files := map[string][]byte{}
	for _, n := range []string{KeyFile, StateFile} {
		if files[n], err = os.ReadFile(filepath.Join(w.dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	foreign, err := os.ReadFile(filepath.Join(other.dir, StateFile))
	if err != nil {
		t.Fatal(err)
	}
	changed := func(edit func(*state)) []byte {
		s := w.state
		edit(&s)
		b, err := cbor.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for label, tc := range map[string]struct {
		file    string
		content []byte // nil: removed
	}{
		"no seed":             {KeyFile, nil},
		"a short seed":        {KeyFile, []byte{1}},
		"no state":            {StateFile, nil},
		"a damaged state":     {StateFile, []byte{1}},
		"state of another":    {StateFile, foreign},
		"another version":     {StateFile, changed(func(s *state) { s.V = 2 })},
		"no keys":             {StateFile, changed(func(s *state) { s.Keys = nil })},
		"one key":             {StateFile, changed(func(s *state) { s.Keys = s.Keys[:1] })},
		"a broken log key":    {StateFile, changed(func(s *state) { s.Log = "x" })},
		"a name that is none": {StateFile, changed(func(s *state) { s.Keys = []string{"", ""} })},
	} {
		path := filepath.Join(w.dir, tc.file)
		if tc.content == nil {
			err = os.Remove(path)
		} else {
			err = os.WriteFile(path, tc.content, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Load(w.dir); !errors.Is(err, ErrFiles) {
			t.Errorf("%s: %v", label, err)
		}
		if err := os.WriteFile(path, files[tc.file], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	load(t, w.dir)
}
