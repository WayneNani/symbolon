package translog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

const testOrigin = "vault.example.org/symbolon-tlog/1"

func signerOf(t testing.TB, name string, typ crypto.NoteKeyType, seed byte) *crypto.NoteSigner {
	t.Helper()
	s, err := crypto.NewNoteSigner(name, typ, bytes.Repeat([]byte{seed}, crypto.NoteSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func vkey(s *crypto.NoteSigner) string { return tlog.NewVerifierKey(s.Key()).String() }

// note signs a checkpoint with the given keys, all co-signatures at one time.
func note(t testing.TB, c tlog.Checkpoint, at uint64, keys ...*crypto.NoteSigner) tlog.Note {
	t.Helper()
	n := tlog.Note{Checkpoint: c}
	for _, k := range keys {
		time := at
		if k.Key().Type() == crypto.NoteEd25519 {
			time = 0
		}
		l, err := tlog.Sign(k, c, time)
		if err != nil {
			t.Fatal(err)
		}
		n.Lines = append(n.Lines, l)
	}
	return n
}

// world is a log and its signer over a fresh database with a clock of its own.
type world struct {
	t      *testing.T
	ctx    context.Context
	db     testdb.DB
	st     *store.Store
	now    time.Time
	dir    string
	key    *crypto.NoteSigner
	leaves int
	logs   bytes.Buffer
	*Signer
}

func newWorld(t *testing.T, witnesses ...*pushWitness) *world {
	t.Helper()
	db := testdb.New(t)
	st, err := store.Open(context.Background(), db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	w := &world{t: t, ctx: context.Background(), db: db, st: st, now: time.Unix(1_800_000_000, 0), dir: t.TempDir(),
		key: signerOf(t, testOrigin, crypto.NoteEd25519, 1)}
	old := jitter
	jitter = func() time.Duration { return 0 }
	t.Cleanup(func() { jitter = old })
	w.restart(witnesses...)
	return w
}

// restart ends the signer and starts a new one, as a new process would.
func (w *world) restart(witnesses ...*pushWitness) {
	w.t.Helper()
	if w.Signer != nil {
		w.drop()
	}
	var entries []string
	var client *http.Client
	for _, p := range witnesses {
		p.now = func() time.Time { return w.now }
		entries = append(entries, p.entry())
		client = p.srv.Client()
	}
	ws, err := ParseWitnesses(strings.Join(entries, ","))
	if err != nil {
		w.t.Fatal(err)
	}
	if len(witnesses) > 1 { // one client for the certificates of all test servers
		client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	}
	l := New(Config{Store: w.st, Origin: testOrigin, Key: w.key, Witnesses: ws, Now: func() time.Time { return w.now }})
	w.Signer = NewSigner(l, w.dir, MinPushInterval, client, slog.New(slog.NewTextHandler(&w.logs, nil)))
	w.t.Cleanup(w.drop)
}

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.db.Admin.Exec(w.ctx, sql, args...); err != nil {
		w.t.Fatal(err)
	}
}

// grow appends n leaves as the trigger of the account logs does. No two leaves are the same, also after a restore.
func (w *world) grow(n int) {
	w.t.Helper()
	for range n {
		w.leaves++
		w.exec("select app.tlog_add(gen_random_uuid(), 0, sha256(int8send($1)))", w.leaves)
	}
}

// restore sets the database back to a tree of size leaves.
func (w *world) restore(size int64) {
	w.t.Helper()
	hs, err := w.st.TreeLeafHashes(w.ctx, 0, size)
	if err != nil {
		w.t.Fatal(err)
	}
	var f tlog.Frontier
	for _, h := range hs {
		f.Append(tlog.Hash(h))
	}
	nodes := [][]byte{}
	for _, h := range f.Nodes() {
		nodes = append(nodes, h[:])
	}
	w.exec("delete from app.tlog_leaves where idx >= $1", size)
	w.exec("update app.tlog_tree set size = $1, frontier = $2", size, nodes)
}

// confirm is symbolon-admin tlog resume.
func (w *world) confirm() {
	w.t.Helper()
	a, err := store.OpenAdmin(w.ctx, w.db.OwnerURL, false)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = a.Close(w.ctx) }()
	h, err := w.log.Head(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := a.ConfirmTree(w.ctx, int64(h.Size), h.Root[:]); err != nil {
		w.t.Fatal(err)
	}
}

// step runs a round after d and checks the size of the offered checkpoint (0: none) and what the round logged: every
// one of texts, and without texts neither a warning nor an alarm.
func (w *world) step(name string, d time.Duration, size uint64, texts ...string) {
	w.t.Helper()
	w.now = w.now.Add(d)
	w.logs.Reset()
	w.round(w.ctx)
	var got uint64
	if b := w.log.Checkpoint(); b != nil {
		n, err := tlog.ParseNote(b, testOrigin)
		if err != nil {
			w.t.Fatalf("%s: %v", name, err)
		}
		if signed, err := n.CheckLog(w.log.key); err != nil || !signed || len(n.Lines) != 1 {
			w.t.Fatalf("%s: checkpoint %s", name, b)
		}
		got = n.Size
	}
	if got != size {
		w.t.Fatalf("%s: checkpoint of size %d, want %d; log: %s", name, got, size, w.logs.String())
	}
	for _, s := range texts {
		if !strings.Contains(w.logs.String(), s) {
			w.t.Fatalf("%s: %q is not in the log: %s", name, s, w.logs.String())
		}
	}
	if len(texts) == 0 && (strings.Contains(w.logs.String(), "WARN") || strings.Contains(w.logs.String(), "ERROR")) {
		w.t.Fatalf("%s: unexpected log: %s", name, w.logs.String())
	}
}

// record returns the size and time of the stored record of a witness (zero without one).
func (w *world) record(name string) store.TreeRecord {
	w.t.Helper()
	rs, err := w.log.Records(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, r := range rs {
		if r.Name == name {
			return r
		}
	}
	return store.TreeRecord{}
}

// pushWitness is a C2SP witness (tlog-witness v1.1.0) with an Ed25519 and an ML-DSA-44 key, written from the
// specification: strict about the request, and with the monitoring endpoint if monitor is set.
type pushWitness struct {
	t       *testing.T
	name    string
	keys    []*crypto.NoteSigner
	log     tlog.VerifierKey
	last    tlog.Checkpoint
	now     func() time.Time
	monitor bool
	pull    bool // listed without a URL
	calls   int
	asked   int // requests to the monitoring endpoint
	olds    []uint64
	answer  func(http.ResponseWriter) // replaces the answers of both endpoints
	srv     *httptest.Server
}

func newPushWitness(t *testing.T, name string, seed byte) *pushWitness {
	t.Helper()
	p := &pushWitness{t: t, name: name,
		keys: []*crypto.NoteSigner{signerOf(t, name, crypto.NoteCosignEd25519, seed), signerOf(t, name, crypto.NoteCosignMLDSA44, seed+100)},
		log:  tlog.NewVerifierKey(signerOf(t, testOrigin, crypto.NoteEd25519, 1).Key()),
		last: tlog.Checkpoint{Origin: testOrigin, Root: tlog.EmptyRoot()}}
	p.srv = httptest.NewTLSServer(p)
	t.Cleanup(p.srv.Close)
	return p
}

// monitored is the answer of the monitoring endpoint: a checkpoint with the lines of the log key and the witness.
func (p *pushWitness) monitored(c tlog.Checkpoint) []byte {
	keys := append([]*crypto.NoteSigner{signerOf(p.t, testOrigin, crypto.NoteEd25519, 1)}, p.keys...)
	return note(p.t, c, uint64(p.now().Unix()), keys...).Encode()
}

// entry is the witness's part of SYMBOLON_WITNESSES.
func (p *pushWitness) entry() string {
	if p.pull {
		return vkey(p.keys[0])
	}
	return vkey(p.keys[0]) + " " + vkey(p.keys[1]) + " " + p.srv.URL + "/w/"
}

func (p *pushWitness) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := r.Header; h.Get("User-Agent") != "symbolon" || len(h) > 3 { // Accept-Encoding, Content-Length
		p.t.Errorf("headers %v", h)
	}
	if r.Method == http.MethodGet {
		p.asked++
	}
	if p.answer != nil {
		if r.Method == http.MethodPost {
			p.calls++
		}
		p.answer(w)
		return
	}
	id := crypto.Hash([]byte(testOrigin))
	switch r.Method + " " + r.URL.Path {
	case "POST /w/add-checkpoint":
		p.calls++
		b, _ := io.ReadAll(r.Body)
		status, body := p.add(string(b))
		w.WriteHeader(status)
		_, _ = w.Write(body)
	case "GET /w/" + hex.EncodeToString(id[:]) + "/checkpoint":
		if !p.monitor || p.last.Size == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(p.monitored(p.last))
	default:
		p.t.Errorf("request %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusTeapot)
	}
}

func (p *pushWitness) add(body string) (int, []byte) {
	head, text, _ := strings.Cut(body, "\n\n")
	lines := strings.Split(head, "\n")
	num, ok := strings.CutPrefix(lines[0], "old ")
	old, err := strconv.ParseUint(num, 10, 63)
	n, perr := tlog.ParseNote([]byte(text), testOrigin)
	if !ok || err != nil || perr != nil || old > n.Size || len(lines) > 64 {
		return http.StatusBadRequest, nil
	}
	p.olds = append(p.olds, old)
	if signed, err := n.CheckLog(p.log); err != nil || !signed {
		return http.StatusForbidden, nil
	}
	if old != p.last.Size {
		return http.StatusConflict, fmt.Appendf(nil, "%d\n", p.last.Size)
	}
	var proof []tlog.Hash
	for _, l := range lines[1:] {
		h, err := base64.StdEncoding.DecodeString(l)
		if err != nil || len(h) != 32 {
			return http.StatusBadRequest, nil
		}
		proof = append(proof, tlog.Hash(h))
	}
	next, err := tlog.Advance(p.last, n, p.log, proof)
	if err != nil {
		return http.StatusUnprocessableEntity, nil
	}
	p.last = next
	signed := note(p.t, next, uint64(p.now().Unix()), p.keys...).Encode()
	return http.StatusOK, signed[len(next.Text())+1:]
}
