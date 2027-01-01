package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

const (
	readPath  = symbolonv1connect.SyncServiceReadProcedure
	writePath = symbolonv1connect.SyncServiceWriteProcedure
	headsPath = symbolonv1connect.VaultServiceGetHeadsProcedure
	envsPath  = symbolonv1connect.AccountServiceGetEnvelopesProcedure
)

// fakeSync sends the parts of a Read or Write to the other services of the fake.
type fakeSync struct {
	f    *fake
	next http.Handler
}

func (s fakeSync) do(ctx context.Context, method string, request []byte) ([]byte, error) {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, method, bytes.NewReader(request))
	r.Header.Set("Content-Type", "application/proto")
	r.Header.Set("Connect-Protocol-Version", "1")
	w := httptest.NewRecorder()
	s.next.ServeHTTP(w, r)
	if w.Code == http.StatusOK {
		return append([]byte{}, w.Body.Bytes()...), nil
	}
	var refusal struct{ Code connect.Code }
	ok(s.f.t, json.Unmarshal(w.Body.Bytes(), &refusal))
	return nil, connect.NewError(refusal.Code, errors.New("refused"))
}

func (s fakeSync) answers(ctx context.Context, queries []*symbolonv1.Query) ([]*symbolonv1.Answer, error) {
	if len(queries) > 64 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("queries"))
	}
	var out []*symbolonv1.Answer
	for _, q := range queries {
		b, _ := s.do(ctx, q.GetMethod(), q.GetRequest())
		out = append(out, &symbolonv1.Answer{Response: b})
	}
	return out, nil
}

func (s fakeSync) Read(ctx context.Context, m *symbolonv1.ReadRequest) (*symbolonv1.ReadResponse, error) {
	a, err := s.answers(ctx, m.GetQueries())
	return &symbolonv1.ReadResponse{Answers: a}, err
}

func (s fakeSync) Write(ctx context.Context, m *symbolonv1.WriteRequest) (*symbolonv1.WriteResponse, error) {
	if n := len(m.GetCommands()); n == 0 || n > 64 || proto.Size(m) > 2<<20 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("commands"))
	}
	res := &symbolonv1.WriteResponse{}
	err := s.f.mem.AllOrNone(func() error {
		for _, c := range m.GetCommands() {
			b, err := s.do(ctx, c.GetMethod(), c.GetRequest())
			if err != nil {
				return err
			}
			res.Responses = append(res.Responses, b)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	res.Answers, err = s.answers(ctx, m.GetQueries())
	return res, err
}

// aheadRig is an account with a vault of one head and one envelope.
type aheadRig struct {
	t     *testing.T
	ctx   context.Context
	f     *fake
	s     *client.Session
	vault logs.ID
}

func newAheadRig(t *testing.T) *aheadRig {
	f := newFake(t)
	r := &aheadRig{t: t, ctx: context.Background(), f: f, s: create(t, f, f.client(), "alice").s, vault: logs.NewID()}
	ok(t, r.s.CreateVault(r.ctx, r.vault))
	r.head(0, nil)
	r.put()
	return r
}

func (r *aheadRig) head(seq uint64, prev *logs.Hash) {
	r.t.Helper()
	ok(r.t, r.s.PutHead(r.ctx, r.vault, sync.HeadAppend{Seq: seq, Prev: prev, Hash: logs.Hash{byte(seq + 1)}, Record: []byte{byte(seq)}}))
}

func (r *aheadRig) put() {
	r.t.Helper()
	_, err := r.s.PutEnvelope(r.ctx, sync.Envelope{ID: logs.NewID(), Recipient: []byte("wrap/a"), Payload: []byte("payload")})
	ok(r.t, err)
}

// ahead asks for the heads and the envelopes ahead.
func (r *aheadRig) ahead() func() {
	r.t.Helper()
	return r.plan(func(ctx context.Context) { r.heads(ctx); r.envs(ctx) })
}

func (r *aheadRig) plan(fn func(context.Context)) func() {
	r.t.Helper()
	end, err := r.s.Ahead(r.ctx, fn)
	ok(r.t, err)
	return end
}

func (r *aheadRig) heads(ctx context.Context) int {
	r.t.Helper()
	p, err := r.s.GetHeads(ctx, r.vault, 0)
	ok(r.t, err)
	return len(p.Records)
}

func (r *aheadRig) envs(ctx context.Context) []sync.Envelope {
	r.t.Helper()
	e, err := r.s.GetEnvelopes(ctx, []byte("wrap/a"), 0)
	ok(r.t, err)
	return e
}

// asked runs fn and returns how often the server was asked for heads, alone or in a Read.
func (r *aheadRig) asked(fn func()) int {
	n := r.f.count(headsPath)
	fn()
	return r.f.count(headsPath) - n
}

// reads reads the heads and wants want of them, from the server or from a held answer.
func (r *aheadRig) reads(what string, want int, sent bool) {
	r.t.Helper()
	n := r.asked(func() {
		if got := r.heads(r.ctx); got != want {
			r.t.Errorf("%s: %d heads, want %d", what, got, want)
		}
	})
	if (n > 0) != sent {
		r.t.Errorf("%s: asked the server %d times, want it asked: %v", what, n, sent)
	}
}

// TestAhead (04 SY-11): one request brings the answers of a plan; the same reads get them as often as they ask, each a
// copy of its own, until the end. A read outside the plan is sent once.
func TestAhead(t *testing.T) {
	r := newAheadRig(t)
	before := r.f.count(readPath)
	var end func()
	if n := r.asked(func() { end = r.ahead() }); n != 1 || r.f.count(readPath) != before+1 {
		t.Fatalf("asked %d times, %d reads", n, r.f.count(readPath)-before)
	}
	r.reads("first", 1, false)
	r.reads("second", 1, false)
	e := r.envs(r.ctx)
	e[0].Payload[0] = 'X'
	if again := r.envs(r.ctx); string(again[0].Payload) != "payload" {
		t.Fatalf("a caller changed the held answer: %s", again[0].Payload)
	}
	const logPath = symbolonv1connect.AccountServiceGetAccountLogProcedure
	logReads := r.f.count(logPath)
	for range 2 {
		l, err := r.s.GetLog(r.ctx, accountLog(r.s.Account()), 0)
		ok(t, err)
		if len(l) != 1 {
			t.Fatalf("log %v", l)
		}
	}
	if n := r.f.count(logPath) - logReads; n != 1 {
		t.Fatalf("a log outside the plan was sent %d times", n)
	}
	r.reads("after the log", 1, false)
	end()
	r.reads("after the end", 1, true)

	// A refused read is refused each time, and never held as an empty answer.
	end = r.ahead()
	for range 2 {
		if _, err := r.s.GetLog(r.ctx, logs.LogID{Kind: logs.KindOrg, ID: r.vault}, 0); err == nil {
			t.Fatal("no error for an org that does not exist")
		}
	}
	// A plan sends nothing either while another sync holds answers.
	n := r.asked(func() { r.ahead()() })
	if n != 1 {
		t.Fatalf("a second plan asked %d times", n)
	}
	end()

	// The end of an earlier sync does not end a later one; a plan without reads sends nothing.
	later := r.ahead()
	end()
	r.reads("after the end of another", 1, false)
	later()
	before = r.f.count(readPath)
	r.plan(func(context.Context) {})()
	if r.f.count(readPath) != before {
		t.Fatal("sent an empty Read")
	}
}

// newVault are the writes of a new vault with one head, and a wrap.
type newVault struct {
	r        *aheadRig
	id, wrap logs.ID
	prev     *logs.Hash // of the head: nil, or a reason to refuse it
}

func (r *aheadRig) newVault() newVault { return newVault{r: r, id: logs.NewID(), wrap: logs.NewID()} }

func (v newVault) write(ctx context.Context) error {
	if err := v.r.s.CreateVault(ctx, v.id); err != nil {
		return err
	}
	if _, err := v.r.s.PutEnvelope(ctx, sync.Envelope{ID: logs.NewID(), Recipient: []byte("wrap/v"), Payload: v.wrap[:]}); err != nil {
		return err
	}
	return v.r.s.PutHead(ctx, v.id, sync.HeadAppend{Prev: v.prev, Hash: logs.Hash{1}, Record: []byte{1}})
}

// heads returns how many heads the vault has.
func (v newVault) heads(ctx context.Context) int {
	p, err := v.r.s.GetHeads(ctx, v.id, 0)
	ok(v.r.t, err)
	return len(p.Records)
}

func (v newVault) plan(ctx context.Context) { _ = v.write(ctx); v.heads(ctx) }

// sent runs fn and returns how often it sent each of the writes of a newVault, in a Write or alone.
func (r *aheadRig) sent(fn func()) (writes, parts int) {
	count := func() (int, int) {
		return r.f.count(writePath), r.f.count(symbolonv1connect.VaultServiceCreateVaultProcedure) +
			r.f.count(symbolonv1connect.AccountServicePutEnvelopeProcedure) + r.f.count(symbolonv1connect.VaultServicePutHeadProcedure)
	}
	w, p := count()
	fn()
	writes, parts = count()
	return writes - w, parts - p
}

// TestAheadWrites (04 SY-12): one request does the writes of a plan and answers its reads after them. The same writes
// afterwards get their answers once, whatever id the envelope has; the next ones are sent.
func TestAheadWrites(t *testing.T) {
	r := newAheadRig(t)
	v := r.newVault()
	var end func()
	if w, p := r.sent(func() { end = r.plan(v.plan) }); w != 1 || p != 3 {
		t.Fatalf("%d requests with %d parts", w, p)
	}
	if w, p := r.sent(func() { ok(t, v.write(r.ctx)) }); w != 0 || p != 0 {
		t.Fatalf("sent again: %d, %d", w, p)
	}
	if n := r.asked(func() {
		if v.heads(r.ctx) != 1 {
			t.Error("the answer is older than the writes")
		}
	}); n != 0 {
		t.Fatal("asked for the heads again")
	}
	is(t, "once more", v.write(r.ctx), sync.ErrConflict)
	end()

	// The cursor of an envelope comes from the server. Two equal writes of a plan are two.
	e := sync.Envelope{Recipient: []byte("wrap/twice"), Payload: []byte("x")}
	var cursors []uint64
	put := func(ctx context.Context) {
		e.ID = logs.NewID()
		n, err := r.s.PutEnvelope(ctx, e)
		ok(t, err)
		cursors = append(cursors, n)
	}
	end = r.plan(func(ctx context.Context) { put(ctx); put(ctx) })
	cursors = nil
	put(r.ctx)
	put(r.ctx)
	if cursors[0] == 0 || cursors[1] <= cursors[0] {
		t.Fatalf("cursors %v", cursors)
	}
	end()
	if w, p := r.sent(func() { put(r.ctx) }); w != 0 || p != 1 {
		t.Fatalf("after the end: %d, %d", w, p)
	}

	// A write that no Write may hold is not planned.
	n := r.f.count(writePath)
	r.plan(func(ctx context.Context) {
		if r.s.CreateOrg(ctx, logs.NewID()) == nil {
			t.Error("created an org in a plan")
		}
	})()
	if r.f.count(writePath) != n || r.f.count(symbolonv1connect.SharingServiceCreateOrgProcedure) != 0 {
		t.Fatal("sent")
	}
}

// TestAheadWritesRefused (04 SY-12): a write that is refused undoes the others. After a lost race the caller starts over;
// after any other refusal the writes are sent alone, and the one that was refused says why.
func TestAheadWritesRefused(t *testing.T) {
	r := newAheadRig(t)
	v := r.newVault()
	v.prev = &logs.Hash{9}
	r.plan(v.plan)()
	if got := v.heads(r.ctx); got != 0 {
		t.Fatalf("%d heads", got)
	}
	end := r.plan(v.plan)
	if w, p := r.sent(func() { is(t, "alone", v.write(r.ctx), sync.ErrSequence) }); w != 0 || p != 3 {
		t.Fatalf("sent %d, %d", w, p)
	}
	end()
	v.prev = nil
	_, err := r.s.Ahead(r.ctx, v.plan) // the vault exists now
	is(t, "lost race", err, sync.ErrConflict)
	r.f.hook(writePath, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("old"))
	})
	v = r.newVault()
	end = r.plan(v.plan)
	ok(t, v.write(r.ctx))
	end()
}

// TestAheadWritesUncertain: an error that leaves open whether the writes were done goes to the caller, and no write is
// taken for done without its answer.
func TestAheadWritesUncertain(t *testing.T) {
	r := newAheadRig(t)
	for name, tc := range map[string]struct {
		res  *symbolonv1.WriteResponse
		code connect.Code
		want error
	}{
		"unreachable": {code: connect.CodeUnavailable, want: client.ErrUnavailable},
		"internal":    {code: connect.CodeInternal, want: client.ErrServer},
		"no answer":   {res: &symbolonv1.WriteResponse{}, want: client.ErrProtocol},
		"no message":  {res: &symbolonv1.WriteResponse{Responses: [][]byte{{}, {0xff}, {}}}, want: client.ErrProtocol},
	} {
		r.f.hook(writePath, func(connect.AnyRequest) (connect.AnyResponse, error) {
			if tc.res == nil {
				return nil, connect.NewError(tc.code, errors.New("failed"))
			}
			return connect.NewResponse(tc.res), nil
		})
		v := r.newVault()
		_, err := r.s.Ahead(r.ctx, v.plan)
		is(t, name, err, tc.want)
		if w, p := r.sent(func() { ok(t, v.write(r.ctx)) }); w != 0 || p != 3 {
			t.Errorf("%s: sent %d, %d", name, w, p)
		}
	}
}

// TestAheadWritesLimits: more writes than one request can hold go in several, in order and the reads with the last.
func TestAheadWritesLimits(t *testing.T) {
	r := newAheadRig(t)
	put := func(ctx context.Context, n, size int) {
		for i := range n {
			_, err := r.s.PutEnvelope(ctx, sync.Envelope{ID: logs.NewID(), Recipient: []byte("wrap/many"),
				Payload: append(make([]byte, size), byte(i))})
			ok(t, err)
		}
	}
	all := func(ctx context.Context) []sync.Envelope {
		e, err := r.s.GetEnvelopes(ctx, []byte("wrap/many"), 0)
		ok(t, err)
		return e
	}
	have := 0
	for _, tc := range []struct{ n, size, requests int }{{64, 1, 1}, {65, 1, 2}, {31, 50_000, 1}, {32, 50_000, 2}} {
		var end func()
		if w, p := r.sent(func() {
			end = r.plan(func(ctx context.Context) { all(ctx); put(ctx, tc.n, tc.size) })
		}); w != tc.requests || p != tc.n {
			t.Errorf("%d of %d bytes: %d requests with %d parts", tc.n, tc.size, w, p)
		}
		if w, p := r.sent(func() { put(r.ctx, tc.n, tc.size) }); w != 0 || p != 0 {
			t.Errorf("%d of %d bytes: sent again %d, %d", tc.n, tc.size, w, p)
		}
		have += tc.n
		if got := all(r.ctx); len(got) != have || got[have-1].Payload[tc.size] != byte(tc.n-1) {
			t.Errorf("%d of %d bytes: %d envelopes, want %d", tc.n, tc.size, len(got), have)
		}
		end()
	}

	// The second request is refused: what the first one did is done, and the rest is sent alone.
	v := r.newVault()
	v.prev = &logs.Hash{9}
	end := r.plan(func(ctx context.Context) { put(ctx, 63, 1); v.plan(ctx) })
	if w, p := r.sent(func() { put(r.ctx, 63, 1); is(t, "alone", v.write(r.ctx), sync.ErrSequence) }); w != 0 || p != 2 {
		t.Errorf("after a refusal: %d, %d", w, p)
	}
	end()
}

// TestAheadEnds: an own write, a read that has to reach the server (SY-8) and a write that was under way while the
// answers were fetched end all held answers.
func TestAheadEnds(t *testing.T) {
	r := newAheadRig(t)
	defer r.ahead()()
	r.head(1, &logs.Hash{1})
	r.reads("after a write", 2, true)
	r.reads("after a write, again", 2, true)

	defer r.ahead()()
	r.reads("held", 2, false)
	if n := r.asked(func() { r.heads(sync.Again(r.ctx)) }); n != 1 {
		t.Fatalf("a repeated fetch asked %d times", n)
	}
	r.reads("after a repeated fetch", 2, true)

	// Lists and reports can be newer than the held logs; in the plan they come from the same state.
	for name, read := range map[string]func(context.Context) error{
		"vaults": func(ctx context.Context) error { return second(r.s.ListVaults(ctx)) },
		"gossip": func(ctx context.Context) error { return second(r.s.GetGossip(ctx)) },
		"tree":   func(ctx context.Context) error { return second(r.s.GetTreeHead(ctx, treeOrigin)) },
	} {
		end := r.ahead()
		ok(t, read(r.ctx))
		r.reads("after a live read: "+name, 2, true)
		end()
		if name != "tree" {
			end = r.plan(func(ctx context.Context) { r.heads(ctx); ok(t, read(ctx)) })
			ok(t, read(r.ctx))
			r.reads("after a held read: "+name, 2, false)
			end()
		}
	}

	// Blobs are named by their content.
	defer r.ahead()()
	_, err := r.s.GetBlobs(r.ctx, r.vault, []sync.BlobRef{{Item: logs.NewID()}})
	ok(t, err)
	r.reads("after blobs", 2, false)

	// From the moment a write is sent nothing is held any more.
	end := r.ahead()
	r.f.hook(symbolonv1connect.VaultServiceCreateVaultProcedure, func(connect.AnyRequest) (connect.AnyResponse, error) {
		r.reads("during a write", 2, true)
		return connect.NewResponse(&symbolonv1.CreateVaultResponse{}), nil
	})
	ok(t, r.s.CreateVault(r.ctx, logs.NewID()))
	end()

	arrived, proceed, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	r.f.hook(symbolonv1connect.VaultServiceCreateVaultProcedure, func(connect.AnyRequest) (connect.AnyResponse, error) {
		close(arrived)
		<-proceed
		return connect.NewResponse(&symbolonv1.CreateVaultResponse{}), nil
	})
	go func() {
		defer close(done)
		ok(t, r.s.CreateVault(r.ctx, logs.NewID()))
	}()
	<-arrived
	defer r.ahead()()
	r.reads("while a write is under way", 2, false) // asked for after the write was sent, and not stored yet
	close(proceed)
	<-done
	r.reads("after a write that was under way", 2, true)
}

// TestAheadMissing: what a Read does not answer, whatever the reason, is asked for alone and never taken as "nothing".
func TestAheadMissing(t *testing.T) {
	r := newAheadRig(t)
	full, err := proto.Marshal(&symbolonv1.GetHeadsResponse{})
	ok(t, err)
	for name, res := range map[string]*symbolonv1.ReadResponse{
		"no answer": {}, "refused": {Answers: []*symbolonv1.Answer{{}, {}}}, "no message": {Answers: []*symbolonv1.Answer{{Response: []byte{0xff}}}},
	} {
		r.f.hook(readPath, func(connect.AnyRequest) (connect.AnyResponse, error) { return connect.NewResponse(res), nil })
		end := r.ahead()
		r.reads(name, 1, true)
		end()
	}
	r.f.hook(readPath, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("old"))
	})
	end := r.ahead()
	r.reads("no Read", 1, true)
	r.reads("no Read, again", 1, false)
	end()
	// A server that cannot be reached is the one error: the sync ends here and does not wait for each read.
	r.f.hook(readPath, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("down"))
	})
	_, err = r.s.Ahead(r.ctx, func(ctx context.Context) { r.heads(ctx) })
	is(t, "unreachable", err, client.ErrUnavailable)
	r.reads("nothing is held", 1, true)
	// More answers than queries: the rest belongs to nothing.
	r.f.hook(readPath, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.ReadResponse{Answers: []*symbolonv1.Answer{{}, {}, {Response: full}, {}}}), nil
	})
	end = r.ahead()
	r.reads("more answers", 1, true)
	end()
}

// TestAheadLimits: at most 64 queries in a Read, the rest is asked for alone, and the held answers are bounded.
func TestAheadLimits(t *testing.T) {
	r := newAheadRig(t)
	end := r.plan(func(ctx context.Context) {
		for n := range uint64(64) {
			_, _ = r.s.GetHeads(ctx, r.vault, 1000+n)
			_, _ = r.s.GetHeads(ctx, r.vault, 1000+n) // once in the Read
		}
		r.heads(ctx)
	})
	if n := r.asked(func() { _, _ = r.s.GetHeads(r.ctx, r.vault, 1063) }); n != 0 {
		t.Fatal("the 64th query was not held")
	}
	r.reads("the 65th", 1, true)
	end()

	big := connect.NewResponse(&symbolonv1.GetEnvelopesResponse{Envelopes: []*symbolonv1.Envelope{
		{EnvelopeId: make([]byte, 16), Recipient: []byte("wrap/a"), Payload: make([]byte, 5<<20), Cursor: 1}}})
	r.f.hook(envsPath, func(connect.AnyRequest) (connect.AnyResponse, error) { return big, nil })
	defer r.plan(func(context.Context) {})()
	before := r.f.count(envsPath)
	for _, recipient := range []string{"wrap/a", "wrap/b"} {
		for range 2 {
			_, err := r.s.GetEnvelopes(r.ctx, []byte(recipient), 0)
			ok(t, err)
		}
	}
	if n := r.f.count(envsPath) - before; n != 3 { // the second answer does not fit beside the first
		t.Fatalf("%d requests, want 3", n)
	}
}
