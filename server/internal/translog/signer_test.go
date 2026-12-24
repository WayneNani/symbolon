package translog

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/filelock"
)

const unconfirmed = "symbolon-admin tlog resume"

// TestSignerLock (LK-3, LK-3a, LK-3b without a witness): nothing is signed before the operator confirmed the tree; then
// growing trees at most every five minutes, the same checkpoint again after a restart; never a tree that does not extend
// the lock.
func TestSignerLock(t *testing.T) {
	w := newWorld(t)
	w.step("empty tree", 0, 0)
	w.grow(3)
	w.step("no lock", 0, 0, "WARN", unconfirmed)
	w.step("the same reason again", time.Minute, 0)
	w.step("and after the push interval", MinPushInterval, 0, unconfirmed)

	w.confirm()
	w.exec("update app.tlog_resume set created_at = now() - interval '61 minutes'")
	w.step("an old confirmation", 0, 0)
	w.confirm()
	w.exec("update app.tlog_resume set root = sha256('')")
	w.step("a confirmation of another tree", 0, 0)
	w.confirm()
	w.grow(1)
	w.step("a confirmation of a prefix", 0, 4)
	first := string(w.log.Checkpoint())

	w.grow(2)
	w.step("grown within the interval", SignInterval-time.Second, 4)
	w.restart()
	if w.log.Checkpoint() != nil {
		t.Fatal("a checkpoint before the first round")
	}
	w.step("after a restart", 0, 6)
	w.step("not grown", time.Hour, 6)
	w.grow(1)
	w.step("grown after the interval", 0, 7)
	if err := os.Remove(w.lock); err != nil {
		t.Fatal(err)
	}
	w.confirm()
	w.step("lock lost while running", 0, 7)

	// Another process signs nothing while this one does, and takes over when it ends.
	second := *w
	second.Signer = NewSigner(New(w.log.cfg), w.dir, MinPushInterval, nil, w.logger)
	defer second.drop()
	second.step("second process", 0, 0)
	w.drop()
	second.step("second process alone", 0, 7)
	w.step("first process again", 0, 0)
	second.drop()
	release, err := filelock.Try(w.lock + ".held")
	if err != nil {
		t.Fatal(err)
	}
	w.step("the lock file in use beside another database", 0, 0, filelock.ErrHeld.Error())
	release()
	w.step("the lock file free", 0, 7)

	// A restored database: refused also when it grows past the lock again, and with a confirmation.
	w.restore(5)
	w.step("restored", 0, 0, "ERROR", "ALARM", errLock.Error())
	w.grow(4)
	w.confirm()
	w.step("restored and grown", MinPushInterval, 0, "ALARM", errLock.Error())
	if string(w.log.Checkpoint()) == first {
		t.Fatal("signed")
	}
}

// TestSignerFailures: the lock is written before the signature; without a readable, writable and own lock, without the
// database and without the file lock nothing is signed.
func TestSignerFailures(t *testing.T) {
	w := newWorld(t)
	w.grow(2)
	boom := errors.New("boom")
	write := writeLock
	defer func() { writeLock = write }()
	writeLock = func(string, tlog.Checkpoint) error { return boom }
	w.confirm()
	w.step("lock not written", 0, 0, "boom")
	writeLock = write
	w.confirm()
	w.step("lock written", 0, 2)

	good, err := os.ReadFile(w.lock)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]func() []byte{
		"damaged": func() []byte { return good[1:] },
		"another origin": func() []byte {
			p := filepath.Join(t.TempDir(), "lock")
			if err := write(p, tlog.Checkpoint{Origin: "vault.example.org/symbolon-tlog/2", Size: 2}); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(p)
			return b
		},
		"another version": func() []byte {
			b := append([]byte{}, good...)
			for i := range b[:len(b)-1] {
				if b[i] == 'v' && b[i+1] == 1 {
					b[i+1] = 2
				}
			}
			return b
		},
	} {
		if err := os.WriteFile(w.lock, content(), 0o600); err != nil {
			t.Fatal(err)
		}
		w.reported.text = ""
		w.step(name, 0, 0, errLockFile.Error())
	}
	if err := os.WriteFile(w.lock, good, 0o600); err != nil {
		t.Fatal(err)
	}
	w.step("the lock again", 0, 2)

	// The database ends the connection of the advisory lock: taken again.
	w.exec("select pg_terminate_backend(pid) from pg_locks where locktype = 'advisory' and database = (select oid from pg_database where datname = current_database())")
	w.step("lock connection lost", 0, 2)
	if err := os.RemoveAll(w.dir); err != nil {
		t.Fatal(err)
	}
	w.restart()
	w.step("no directory", 0, 0, "no such file")
	w.st.Close()
	w.step("no database", 0, 0, "closed pool")
	if err := w.vouched(w.ctx); err == nil || errors.Is(err, errUnconfirmed) {
		t.Fatalf("confirmation without a database: %v", err)
	}
	w.now = w.now.Add(MinPushInterval)
	w.anchors = anchors{at: w.now, found: []tlog.Checkpoint{{}}}
	if err := w.anchored(w.ctx, true); err == nil || errors.Is(err, errAnchor) {
		t.Fatalf("anchor without a database: %v", err)
	}
}

// TestSignerAnchors (LK-3b): a missing lock is made good by the checkpoints the witnesses co-signed last; one the tree
// does not extend forbids the signature, also with a confirmation.
func TestSignerAnchors(t *testing.T) {
	a, b := newPushWitness(t, "a.example/w", 1), newPushWitness(t, "b.example/w", 2)
	w := newWorld(t, a, b)
	w.step("empty tree", 0, 0)
	w.grow(5)
	w.step("no witness offers a checkpoint", 0, 0, unconfirmed)
	w.confirm()
	w.step("confirmed", MinPushInterval, 5, "checkpoint co-signed")
	if a.last.Size != 5 || b.last.Size != 5 {
		t.Fatalf("pushed %d and %d", a.last.Size, b.last.Size)
	}
	lose := func() {
		t.Helper()
		if err := os.Remove(w.lock); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		w.restart(a, b)
	}
	b.answer = func(rw http.ResponseWriter) {
		empty := tlog.Checkpoint{Origin: testOrigin, Root: tlog.EmptyRoot()}
		_, _ = rw.Write(b.monitored(empty))
	}
	lose()
	w.step("a co-signed empty tree", 0, 0, unconfirmed)
	down := func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) }
	b.answer = down
	lose()
	w.step("one witness offers nothing, the other is down", 0, 0, unconfirmed)
	b.answer = nil
	a.monitor = true
	w.grow(1)
	lose()
	w.step("one witness vouches, the other offers nothing", 0, 6)

	b.answer = down
	lose()
	w.step("the other is down", 0, 0, unconfirmed)
	b.answer = func(w http.ResponseWriter) { _, _ = w.Write([]byte("nonsense")) }
	lose()
	w.step("the other answers nonsense", 0, 0, unconfirmed)
	b.answer = func(w http.ResponseWriter) { _, _ = w.Write(a.monitored(a.last)) }
	lose()
	w.step("the other answers with a foreign co-signature", 0, 0, unconfirmed)
	invented := tlog.Checkpoint{Origin: testOrigin, Size: 1 << 40}
	b.answer = func(rw http.ResponseWriter) {
		_, _ = rw.Write(note(t, invented, uint64(w.now.Unix()), b.keys...).Encode())
	}
	lose()
	w.step("the other answers without the line of the log key", 0, 0, unconfirmed)
	b.srv.Close()
	lose()
	w.step("the other is gone", 0, 0, unconfirmed)
	w.step("not asked again at once", time.Minute, 0)

	b = newPushWitness(t, "b.example/w", 2)
	good := a.last
	a.last.Root[0] ^= 1
	lose()
	w.confirm()
	w.step("another tree", 0, 0, "ALARM", errAnchor.Error())
	a.last = good
	w.restore(4)
	lose()
	w.confirm()
	w.step("a restored database", 0, 0, "ALARM", errAnchor.Error())

	// LK-3c: a snapshot that set the lock back as well. The witnesses are asked after the start, and again while one of
	// them does not answer.
	head, err := w.log.Head(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeLock(w.lock, head); err != nil {
		t.Fatal(err)
	}
	w.restart(a, b)
	w.step("restored with the lock", 0, 0, "ALARM", errAnchor.Error())
	a.answer = down
	w.restart(a, b)
	w.step("restored with the lock, the witness is down", 0, 4)
	a.answer = nil
	asked := a.asked
	w.step("the witness is not asked again at once", time.Minute, 4)
	if a.asked != asked {
		t.Fatal("asked before the interval ended")
	}
	w.step("the witness answers again", MinPushInterval-time.Minute, 0, "ALARM", errAnchor.Error())
	if a.asked != asked+1 {
		t.Fatalf("asked %d times", a.asked-asked)
	}
	w.step("every witness answered", MinPushInterval, 0, "ALARM", errAnchor.Error())
	if a.asked != asked+1 {
		t.Fatal("asked although the lock is there and every witness answered")
	}
}

// TestPush (WP-1, WP-2): the first checkpoint at once, growth after 15 minutes, a refresh after 4 hours; a third party's
// submission costs one more call; what the witness signed is stored as one record.
func TestPush(t *testing.T) {
	p, pull := newPushWitness(t, "a.example/w", 1), newPushWitness(t, "b.example/w", 2)
	pull.pull = true
	w := newWorld(t, p, pull)
	w.grow(3)
	w.confirm()
	const signed = "checkpoint co-signed"
	expect := func(name string, calls int, size int64) {
		t.Helper()
		r := w.record("a.example/w")
		if p.calls != calls || r.Size != size || (size > 0 && r.Time > w.now.Unix()) {
			t.Fatalf("%s: %d calls (olds %d), record of size %d", name, p.calls, p.olds, r.Size)
		}
	}
	w.step("first", 0, 3, signed)
	expect("first", 1, 3)
	w.grow(4)
	w.step("grown", SignInterval, 7)
	expect("grown", 1, 3)
	w.step("grown, due", MinPushInterval-SignInterval, 7, signed)
	expect("grown, due", 2, 7)
	w.step("no growth", refreshInterval-time.Second, 7)
	expect("no growth", 2, 7)
	before := w.record("a.example/w").Time
	w.step("refresh", time.Second, 7, signed)
	if expect("refresh", 3, 7); w.record("a.example/w").Time <= before {
		t.Fatal("the refresh is not stored")
	}

	// A restart keeps the size and does not call early.
	w.grow(1)
	w.restart(p, pull)
	w.step("restart", MinPushInterval-time.Second, 8)
	expect("restart", 3, 7)
	// A third party submits the public checkpoint first: 409, once more from there, and the next call later.
	proof, err := w.log.Proof(w.ctx, 7, 8)
	if err != nil {
		t.Fatal(err)
	}
	body := "old 7\n"
	for _, h := range proof {
		body += base64.StdEncoding.EncodeToString(h[:]) + "\n"
	}
	if status, _ := p.add(body + "\n" + string(w.log.Checkpoint())); status != http.StatusOK {
		t.Fatalf("third party: status %d", status)
	}
	w.step("third party", time.Second, 8, signed)
	expect("third party", 5, 8)
	w.grow(1)
	w.step("budget", 2*MinPushInterval-time.Second, 9)
	expect("budget", 5, 8)
	w.step("budget over", time.Second, 9, signed)
	expect("budget over", 6, 9)
	w.restart(p, pull)
	w.step("restart after an hour", time.Hour, 9)
	expect("restart after an hour", 6, 9)
	if pull.calls != 0 {
		t.Fatal("pushed to a witness without a URL")
	}
	if want := "[0 3 7 7 7 8 8]"; fmt.Sprint(p.olds) != want {
		t.Fatalf("old sizes %d, want %s", p.olds, want)
	}
}

// TestPushAnswers (WP-1, WP-2): what an answer other than fresh co-signatures does. Nothing is stored, and an answer that
// shows another tree is an alarm.
func TestPushAnswers(t *testing.T) {
	p := newPushWitness(t, "a.example/w", 1)
	w := newWorld(t, p)
	w.grow(4)
	w.confirm()
	w.step("sign", 0, 4)
	p.last.Size = 0
	status := func(code int, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	n, err := tlog.ParseNote(w.log.Checkpoint(), testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	lines := func(at time.Duration, keys ...*crypto.NoteSigner) func(http.ResponseWriter) {
		return func(rw http.ResponseWriter) {
			_, _ = rw.Write(note(t, n.Checkpoint, uint64(w.now.Add(at).Unix()), keys...).Encode()[len(n.Text())+1:])
		}
	}
	const alarm, warn = "ALARM: the witness co-signed another tree", "level=WARN msg=\"checkpoint not co-signed\""
	for _, tc := range []struct {
		name   string
		old    uint64
		answer func(http.ResponseWriter)
		calls  int
		texts  []string
	}{
		{"400", 0, status(400, ""), 1, []string{warn, "status 400"}},
		{"403", 0, status(403, ""), 1, []string{warn, "status 403"}},
		{"404", 0, status(404, ""), 1, []string{warn, "status 404"}},
		{"500", 0, status(500, ""), 1, []string{warn, "status 500"}},
		{"422", 2, status(422, ""), 1, []string{alarm}},
		{"409 with a larger size than signed", 2, status(409, "5\n"), 1, []string{alarm}},
		{"409 with the size of the request", 4, status(409, "4\n"), 1, []string{alarm}},
		{"409 twice", 0, status(409, "4\n"), 2, []string{warn, "status 409"}},
		{"409 without a size", 0, status(409, "x"), 1, []string{warn, errAnswer.Error()}},
		{"too long", 0, status(200, strings.Repeat("x", maxAnswer+1)), 1, []string{warn, errAnswer.Error()}},
		{"no line", 0, status(200, ""), 1, []string{warn, errAnswer.Error()}},
		{"one line of two (CO-1)", 0, lines(0, p.keys[0]), 1, []string{warn, errAnswer.Error()}},
		{"clock ahead (TL-15)", 0, lines(601*time.Second, p.keys...), 1, []string{warn, errAnswer.Error()}},
		{"broken body", 0, func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write([]byte("x"))
		}, 1, []string{warn, "unexpected EOF"}},
		{"an old size beyond the tree", 9, nil, 0, []string{warn, ErrInput.Error()}},
	} {
		w.exec("delete from app.tlog_records")
		p.answer, p.calls = tc.answer, 0
		w.targets[0].old, w.targets[0].refresh = tc.old, w.now
		w.step(tc.name, 2*MinPushInterval, 4, tc.texts...)
		if p.calls != tc.calls || w.record(p.name).Size != 0 {
			t.Fatalf("%s: %d calls, record %+v", tc.name, p.calls, w.record(p.name))
		}
	}
	p.answer = lines(600*time.Second, p.keys...)
	w.targets[0].old = 0
	w.step("600 seconds ahead", 2*MinPushInterval, 4, "checkpoint co-signed")
	p.srv.Close()
	w.step("gone", refreshInterval, 4, warn, "refused")
	w.targets[0].URL = "https://a b"
	w.step("no URL", refreshInterval, 4, warn, "invalid character")

	// The records cannot be read: no push, the checkpoint stays.
	w.restart(p)
	w.exec("alter function app.tlog_records_of(text) rename to gone")
	w.step("no records", 0, 4, "tlog_records_of")
}

// TestJitter: the delay stays below two minutes.
func TestJitter(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 100 {
		d := jitter()
		if d < 0 || d >= maxJitter {
			t.Fatal(d)
		}
		seen[d] = true
	}
	if len(seen) < 2 {
		t.Fatal("not random")
	}
}

// TestRun: the signer works at once and on every tick, and gives up its locks at the end.
func TestRun(t *testing.T) {
	w := newWorld(t)
	w.grow(1)
	w.confirm()
	ctx, cancel := context.WithCancel(w.ctx)
	tick, done := make(chan time.Time), make(chan struct{})
	go func() { w.Run(ctx, tick); close(done) }()
	tick <- time.Time{} // the first round is over
	if w.log.Checkpoint() == nil {
		t.Fatal("no checkpoint")
	}
	cancel()
	<-done
	if w.log.Checkpoint() != nil || w.held != nil {
		t.Fatal("still signing")
	}
	if NewSigner(w.log, w.dir, MinPushInterval, nil, w.logger).client == nil {
		t.Fatal("no client")
	}
}
