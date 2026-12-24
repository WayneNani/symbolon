package witness

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const origin = "https://vault.example.org"

var ctx = context.Background()

// grow appends n account-log entries of a fresh account to the server (memserver logs them).
func grow(t *testing.T, srv *memserver.Server, n int) {
	t.Helper()
	acct := logs.NewID()
	s := srv.Session(acct)
	var prev *logs.Hash
	for i := range n {
		h := logs.Hash{byte(i + 1), acct[0]}
		if err := s.AppendLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, sync.Append{Seq: uint64(i), Prev: prev,
			Hash: h, Bytes: []byte{1}}); err != nil {
			t.Fatal(err)
		}
		prev = &h
	}
}

// lying wraps the server's session with replaceable answers.
type lying struct {
	Server
	head  func(tlog.Served) tlog.Served
	proof error
	add   error
}

func (l *lying) GetTreeHead(ctx context.Context) (tlog.Served, error) {
	h, err := l.Server.GetTreeHead(ctx)
	if l.head != nil {
		h = l.head(h)
	}
	return h, err
}

func (l *lying) GetConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error) {
	if l.proof != nil {
		return nil, l.proof
	}
	return l.Server.GetConsistencyProof(ctx, from, to)
}

func (l *lying) AddCosignature(ctx context.Context, c tlog.ServedCosig) (bool, error) {
	if l.add != nil {
		return false, l.add
	}
	return l.Server.AddCosignature(ctx, c)
}

func setup(t *testing.T) (*memserver.Server, *Witness, *lying) {
	t.Helper()
	dir := t.TempDir()
	kid, err := Init(dir, origin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, origin); !errors.Is(err, ErrExists) {
		t.Fatal("second init")
	}
	srv := memserver.New(func() uint64 { return 1 })
	srv.SetTransparency(origin, kid)
	k, st, err := Load(dir)
	if err != nil || k.Kid() != kid || st.Origin != origin || st.Size != 0 {
		t.Fatalf("load: %v", err)
	}
	l := &lying{Server: srv.Session(logs.ID{})}
	return srv, &Witness{Dir: dir, Keys: k, State: st, Server: l, Now: func() time.Time { return time.Unix(100, 0) },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, l
}

func TestPoll(t *testing.T) {
	srv, w, l := setup(t)
	grow(t, srv, 2)
	if stored, err := w.Poll(ctx); err != nil || !stored {
		t.Fatalf("first head: %v %v", stored, err)
	}
	grow(t, srv, 3)
	if stored, err := w.Poll(ctx); err != nil || !stored {
		t.Fatalf("extension: %v", err)
	}
	if w.State.Size != 5 {
		t.Fatalf("state %d", w.State.Size)
	}
	_, st, err := Load(w.Dir)
	if err != nil || st != w.State {
		t.Fatal("state not stored")
	}
	// The same head again is co-signed again (a refresh with a later time).
	w.Now = func() time.Time { return time.Unix(200, 0) }
	if stored, err := w.Poll(ctx); err != nil || !stored {
		t.Fatalf("refresh: %v %v", stored, err)
	}
	h, _ := srv.Session(logs.ID{}).GetTreeHead(ctx)
	c, _ := tlog.DecodeCosig(h.Cosigs[0].Cosig)
	if c.Time != 200 {
		t.Fatal("refresh not uploaded")
	}
	// Lies: a smaller head, another root at the same size, a larger head whose proof fails. None is co-signed and
	// the state stays.
	before := w.State
	for name, edit := range map[string]func(tlog.Served) tlog.Served{
		"rollback": func(h tlog.Served) tlog.Served { h.Size--; return h },
		"split":    func(h tlog.Served) tlog.Served { h.Root[0] ^= 1; return h },
	} {
		l.head = edit
		if _, err := w.Poll(ctx); err == nil {
			t.Fatalf("%s accepted", name)
		}
		if w.State != before {
			t.Fatalf("%s changed the state", name)
		}
		var buf bytes.Buffer
		w.Log = slog.New(slog.NewTextHandler(&buf, nil))
		w.round(ctx)
		if !bytes.Contains(buf.Bytes(), []byte("ALARM")) {
			t.Fatalf("%s: no alarm logged: %s", name, buf.String())
		}
	}
	l.head = nil
	// A larger head with another root: the proof into it fails, nothing is co-signed.
	grow(t, srv, 1)
	l.head = func(h tlog.Served) tlog.Served { h.Root[0] ^= 1; return h }
	if _, err := w.Poll(ctx); !errors.Is(err, tlog.ErrSplit) || w.State != before {
		t.Fatalf("larger split head: %v", err)
	}
	l.head = nil
	// Transport failures.
	l.proof = errBoom
	if _, err := w.Poll(ctx); !errors.Is(err, errBoom) {
		t.Fatal("proof failure")
	}
	l.proof = nil
	l.add = errBoom
	if _, err := w.Poll(ctx); !errors.Is(err, errBoom) {
		t.Fatal("upload failure")
	}
	if w.State.Size != 6 {
		t.Fatal("the state is written before the upload")
	}
	var buf bytes.Buffer
	w.Log = slog.New(slog.NewTextHandler(&buf, nil))
	w.round(ctx)
	if !bytes.Contains(buf.Bytes(), []byte("poll failed")) {
		t.Fatalf("no warning: %s", buf.String())
	}
	l.add = nil
	buf.Reset()
	w.round(ctx)
	if !bytes.Contains(buf.Bytes(), []byte("co-signed")) {
		t.Fatalf("no info: %s", buf.String())
	}
}

// TestWriteFailures: a state that cannot be written fails the init and the poll before anything is co-signed.
func TestWriteFailures(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, StateFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(d, origin); err == nil {
		t.Fatal("init over a directory named like the state")
	}
	failWrites(t, KeyFile)
	f := t.TempDir()
	if _, err := Init(f, origin); !errors.Is(err, errBoom) {
		t.Fatalf("init without a stored key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f, StateFile)); err == nil {
		t.Fatal("a state without a key")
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

// signing records what the witness has on the disk when it co-signs.
type signing struct {
	Server
	dir    string
	states []tlog.WitnessState
}

func (s *signing) AddCosignature(ctx context.Context, c tlog.ServedCosig) (bool, error) {
	_, st, err := Load(s.dir)
	if err != nil {
		return false, err
	}
	s.states = append(s.states, st)
	return s.Server.AddCosignature(ctx, c)
}

// TestStateBeforeCosignature (WI-2): the new state is stored before the co-signature leaves; when it may not survive a
// power failure, nothing is co-signed, and the next round stores it again and goes on.
func TestStateBeforeCosignature(t *testing.T) {
	srv, w, _ := setup(t)
	rec := &signing{Server: w.Server, dir: w.Dir}
	w.Server = rec
	grow(t, srv, 1)
	t.Run("not durable", func(t *testing.T) {
		failWrites(t, StateFile)
		if _, err := w.Poll(ctx); !errors.Is(err, errBoom) {
			t.Fatal(err)
		}
		if len(rec.states) != 0 || w.State.Size != 0 {
			t.Fatalf("co-signed %d heads, state %d", len(rec.states), w.State.Size)
		}
	})
	if _, err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(rec.states) != 1 || rec.states[0].Size != 1 || rec.states[0] != w.State {
		t.Fatalf("states at the co-signature: %+v", rec.states)
	}
}

var errBoom = errors.New("boom")

type failing struct{ Server }

func (failing) GetTreeHead(context.Context) (tlog.Served, error) { return tlog.Served{}, errBoom }

func TestPollHeadFailure(t *testing.T) {
	_, w, _ := setup(t)
	w.Server = failing{}
	if _, err := w.Poll(ctx); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
}

func TestStateWriteFailure(t *testing.T) {
	srv, w, _ := setup(t)
	grow(t, srv, 1)
	w.Dir = filepath.Join(w.Dir, "missing")
	if _, err := w.Poll(ctx); err == nil {
		t.Fatal("state written into a missing directory")
	}
	if w.State.Size != 0 {
		t.Fatal("state advanced without being written")
	}
}

func TestRun(t *testing.T) {
	srv, w, _ := setup(t)
	grow(t, srv, 1)
	c, cancel := context.WithCancel(ctx)
	tick := make(chan time.Time, 1)
	tick <- time.Now()
	done := make(chan struct{})
	go func() {
		w.Run(c, tick)
		close(done)
	}()
	for {
		h, _ := srv.Session(logs.ID{}).GetTreeHead(ctx)
		if len(h.Cosigs) == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := Load(dir); !errors.Is(err, ErrFiles) {
		t.Fatal("empty directory")
	}
	if _, err := Init(dir, origin); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, KeyFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", info.Mode())
	}
	for name, mod := range map[string]func(){
		"short key":     func() { _ = os.WriteFile(filepath.Join(dir, KeyFile), []byte{1}, 0o600) },
		"missing state": func() { _ = os.Remove(filepath.Join(dir, StateFile)) },
		"bad state":     func() { _ = os.WriteFile(filepath.Join(dir, StateFile), []byte{1}, 0o600) },
	} {
		d := t.TempDir()
		if _, err := Init(d, origin); err != nil {
			t.Fatal(err)
		}
		dir = d
		mod()
		if _, _, err := Load(d); !errors.Is(err, ErrFiles) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Init into a path that cannot be a directory, and into a read-only directory.
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, nil, 0o600)
	if _, err := Init(filepath.Join(f, "x"), origin); err == nil {
		t.Fatal("init below a file")
	}
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(ro, 0o700) }()
	if _, err := Init(ro, origin); err == nil {
		t.Fatal("init into a read-only directory")
	}
}
