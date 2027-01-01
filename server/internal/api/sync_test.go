package api_test

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// readMethods returns the methods that the contract allows in a Read.
func readMethods() []string {
	fd := (&symbolonv1.Query{}).ProtoReflect().Descriptor().Fields().ByName("method")
	return fieldRules(fd).GetString().GetIn()
}

// writeMethods returns the methods that the contract allows in a Write.
func writeMethods() []string {
	fd := (&symbolonv1.Command{}).ProtoReflect().Descriptor().Fields().ByName("method")
	return fieldRules(fd).GetString().GetIn()
}

// compareReads sends every allowed request of p once more in a Read, between two others: it must get the same answer as
// alone, and none where the request alone is refused.
func compareReads(t *testing.T, p *client, answered, refused map[string]bool) {
	p.reads = func(method string, request []byte, status int, response []byte) {
		if !slices.Contains(readMethods(), method) {
			return
		}
		reads := p.reads
		p.reads = nil
		defer func() { p.reads = reads }()
		list := &symbolonv1.Query{Method: symbolonv1connect.SharingServiceListVaultsProcedure}
		res, err := p.sync.Read(context.Background(), &symbolonv1.ReadRequest{
			Queries: []*symbolonv1.Query{list, {Method: method, Request: request}, list}})
		if err != nil || len(res.GetAnswers()) != 3 {
			t.Errorf("Read of %s: %v, %v", method, err, res)
			return
		}
		got := res.GetAnswers()
		if (got[0].Response == nil) != (got[2].Response == nil) {
			t.Errorf("Read of %s changes the query after it", method)
		}
		if status != http.StatusOK {
			refused[method] = true
			if got[1].Response != nil {
				t.Errorf("Read of %s answers what the method refuses (%d)", method, status)
			}
			return
		}
		answered[method] = true
		if got[1].Response == nil || !bytes.Equal(got[1].GetResponse(), response) {
			t.Errorf("Read of %s: %x, alone %x", method, got[1].GetResponse(), response)
		}
	}
}

// TestReadMethods: a Read holds only methods that exist and need a read privilege of a session.
func TestReadMethods(t *testing.T) {
	methods := map[string]protoreflect.MethodDescriptor{}
	for _, md := range appMethods(t) {
		methods["/"+string(md.Parent().FullName())+"/"+string(md.Name())] = md
	}
	for _, m := range readMethods() {
		md, ok := methods[m]
		if !ok {
			t.Fatalf("no method %s", m)
		}
		if p := auth.Privilege(md); p != store.AccountRead && p != store.VaultRead {
			t.Errorf("%s needs %q", m, p)
		}
	}
}

func query(t *testing.T, method string, m proto.Message) *symbolonv1.Query {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return &symbolonv1.Query{Method: method, Request: b}
}

func TestReadRefusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := e.signUp("alice")
	list := query(t, symbolonv1connect.SharingServiceListVaultsProcedure, &symbolonv1.ListVaultsRequest{})
	read := func(qs ...*symbolonv1.Query) (*symbolonv1.ReadResponse, error) {
		return c.sync.Read(ctx, &symbolonv1.ReadRequest{Queries: qs})
	}
	for name, qs := range map[string][]*symbolonv1.Query{
		"no query":  nil,
		"65":        slices.Repeat([]*symbolonv1.Query{list}, 65),
		"a write":   {list, {Method: symbolonv1connect.VaultServiceCreateVaultProcedure}},
		"a Read":    {{Method: symbolonv1connect.SyncServiceReadProcedure}},
		"no method": {{}},
		"too long":  {{Method: list.GetMethod(), Request: randBytes(4097)}},
	} {
		_, err := read(qs...)
		expect(t, name, err, connect.CodeInvalidArgument)
	}
	// Input rules and the encoding of a query are checked for it alone.
	res := must(read(&symbolonv1.Query{Method: list.GetMethod(), Request: []byte{0xff}},
		query(t, list.GetMethod(), &symbolonv1.ListVaultsRequest{PageSize: 100000}), list))
	a := res.GetAnswers()
	if len(a) != 3 || a[0].Response != nil || a[1].Response != nil || a[2].Response == nil {
		t.Fatalf("answers %v", a)
	}
	// A failure in the database leaves the answers around it alone.
	if _, err := e.db.Admin.Exec(ctx, "revoke select on app.vault_members from app_rw"); err != nil {
		t.Fatal(err)
	}
	log := query(t, symbolonv1connect.AccountServiceGetAccountLogProcedure, &symbolonv1.GetAccountLogRequest{})
	a = must(read(log, list, log)).GetAnswers()
	if len(a) != 3 || a[0].Response == nil || a[1].Response != nil || !bytes.Equal(a[0].Response, a[2].Response) {
		t.Fatalf("answers %v", a)
	}
	e.st.Close()
	_, err := read(list)
	if err == nil {
		t.Fatal("answered without a database")
	}
}

// TestReadLimits: every query counts against the limit per client address, and large answers end the response.
func TestReadLimits(t *testing.T) {
	limit := ratelimit.New(0, 5)
	e := newEnvWith(t, func(cfg *api.Config) { cfg.Requests = limit })
	ctx := context.Background()
	c := e.signUp("alice")
	list := &symbolonv1.Query{Method: symbolonv1connect.SharingServiceListVaultsProcedure}
	read := func(n int) error {
		_, err := c.sync.Read(ctx, &symbolonv1.ReadRequest{Queries: slices.Repeat([]*symbolonv1.Query{list}, n)})
		return err
	}
	expect(t, "4 of 5", read(5), 0)
	expect(t, "2 of 1", read(3), connect.CodeResourceExhausted)
	expect(t, "1 of 1", read(2), 0)
	expect(t, "0 of 0", read(1), 0)
	expect(t, "1 of 0", read(2), connect.CodeResourceExhausted)

	e = newEnv(t)
	c = e.signUp("alice")
	prev := c.genesisHash
	for i := range uint64(6) {
		h := randBytes(32)
		must(c.acct.AppendAccountLogEntry(ctx, &symbolonv1.AppendAccountLogEntryRequest{Entry: &symbolonv1.LogAppend{
			Seq: i + 1, PrevHash: prev, EntryHash: h, Entry: []byte(strings.Repeat("x", 1<<20))}}))
		prev = h
	}
	log := query(t, symbolonv1connect.AccountServiceGetAccountLogProcedure, &symbolonv1.GetAccountLogRequest{FromSeq: 5})
	a := must(c.sync.Read(ctx, &symbolonv1.ReadRequest{Queries: slices.Repeat([]*symbolonv1.Query{log}, 5)})).GetAnswers()
	if len(a) != 2 || a[0].Response == nil || a[1].Response == nil {
		t.Fatalf("%d answers", len(a))
	}
}

// TestReadTogether: devices of an account that read at the same time all get every answer, also where a read writes an
// access record (05 AU-1).
func TestReadTogether(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := e.signUp("alice")
	vault := randID()
	must(c.vault.CreateVault(ctx, &symbolonv1.CreateVaultRequest{VaultId: vault[:]}))
	qs := []*symbolonv1.Query{
		query(t, symbolonv1connect.AccountServiceGetAccountLogProcedure, &symbolonv1.GetAccountLogRequest{}),
		query(t, symbolonv1connect.VaultServiceGetVaultLogProcedure, &symbolonv1.GetVaultLogRequest{VaultId: vault[:]}),
		query(t, symbolonv1connect.VaultServiceGetHeadsProcedure, &symbolonv1.GetHeadsRequest{VaultId: vault[:]}),
		query(t, symbolonv1connect.AccountServiceGetGossipProcedure, &symbolonv1.GetGossipRequest{}),
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 5 {
				res, err := c.sync.Read(ctx, &symbolonv1.ReadRequest{Queries: qs})
				if err != nil {
					t.Error(err)
					return
				}
				for i, a := range res.GetAnswers() {
					if a.Response == nil {
						t.Errorf("no answer to %s", qs[i].GetMethod())
					}
				}
			}
		})
	}
	wg.Wait()
}

// TestWriteMethods: a Write holds only methods that exist and need a write privilege of a session.
func TestWriteMethods(t *testing.T) {
	methods := map[string]protoreflect.MethodDescriptor{}
	for _, md := range appMethods(t) {
		methods["/"+string(md.Parent().FullName())+"/"+string(md.Name())] = md
	}
	for _, m := range writeMethods() {
		md, ok := methods[m]
		if !ok {
			t.Fatalf("no method %s", m)
		}
		if p := auth.Privilege(md); p != store.AccountWrite && p != store.VaultWrite {
			t.Errorf("%s needs %q", m, p)
		}
	}
}

func command(t *testing.T, method string, m proto.Message) *symbolonv1.Command {
	t.Helper()
	q := query(t, method, m)
	return &symbolonv1.Command{Method: q.GetMethod(), Request: q.GetRequest()}
}

// vaultCommands returns the commands of a new vault with a genesis, an item and a head after prev.
func vaultCommands(t *testing.T, prev []byte) (store.ID, []*symbolonv1.Command) {
	vault := randID()
	g, _ := appendEntry(0, nil)
	return vault, []*symbolonv1.Command{
		command(t, symbolonv1connect.VaultServiceCreateVaultProcedure, &symbolonv1.CreateVaultRequest{VaultId: vault[:]}),
		command(t, symbolonv1connect.VaultServiceAppendVaultLogEntryProcedure, &symbolonv1.AppendVaultLogEntryRequest{VaultId: vault[:], Entry: g}),
		command(t, symbolonv1connect.VaultServicePutItemBlobsProcedure, &symbolonv1.PutItemBlobsRequest{VaultId: vault[:],
			Blobs: []*symbolonv1.ItemBlob{{ItemId: randBytes(16), Blob: []byte("b")}}}),
		command(t, symbolonv1connect.VaultServicePutHeadProcedure, &symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)),
			PrevHash: prev, HeadHash: randBytes(32), Head: []byte("h")}),
	}
}

// TestWrite (04 SY-12): the writes see each other, the answers show them, and a refused one undoes all.
func TestWrite(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := e.signUp("alice")
	heads := func(vault store.ID) *symbolonv1.Query {
		return query(t, symbolonv1connect.VaultServiceGetHeadsProcedure, &symbolonv1.GetHeadsRequest{VaultId: vault[:]})
	}
	vault, cs := vaultCommands(t, nil)
	res := must(c.sync.Write(ctx, &symbolonv1.WriteRequest{Commands: cs,
		Queries: []*symbolonv1.Query{heads(vault), heads(randID())}}))
	a := res.GetAnswers()
	if len(res.GetResponses()) != 4 || len(a) != 2 || a[1].Response != nil {
		t.Fatalf("%d responses, answers %v", len(res.GetResponses()), a)
	}
	got := &symbolonv1.GetHeadsResponse{}
	if err := proto.Unmarshal(a[0].GetResponse(), got); err != nil || len(got.GetHeads()) != 1 {
		t.Fatalf("heads %v, %v", got, err)
	}

	vaults := func() int { return len(must(c.share.ListVaults(ctx, &symbolonv1.ListVaultsRequest{})).GetVaults()) }
	lost, cs := vaultCommands(t, randBytes(32))
	_, err := c.sync.Write(ctx, &symbolonv1.WriteRequest{Commands: cs})
	_, alone := c.vault.PutHead(ctx, &symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)), Seq: 5,
		PrevHash: randBytes(32), HeadHash: randBytes(32), Head: []byte("h")})
	if code(err) == 0 || code(alone) != connect.CodeFailedPrecondition {
		t.Fatalf("the last write is refused: %v, alone %v", err, alone)
	}
	if n := vaults(); n != 1 {
		t.Fatalf("%d vaults", n)
	}
	if n := must(rowCount(ctx, e, "select count(*) from app.log_entries where log_id = $1", lost)); n != 0 {
		t.Fatalf("%d entries of the lost vault", n)
	}
	_, err = c.sync.Write(ctx, &symbolonv1.WriteRequest{Commands: append(cs[:1:1], cs[0])})
	expect(t, "a taken id", err, connect.CodeAlreadyExists)

	// A failure in the database is no refusal of a method, and nothing of it is told.
	if _, err := e.db.Admin.Exec(ctx, "drop table app.vault_heads cascade"); err != nil {
		t.Fatal(err)
	}
	_, cs = vaultCommands(t, nil)
	_, err = c.sync.Write(ctx, &symbolonv1.WriteRequest{Commands: cs})
	expect(t, "a broken database", err, connect.CodeInternal)
	if n := vaults(); n != 1 {
		t.Fatalf("%d vaults", n)
	}
	e.st.Close()
	_, err = c.sync.Write(ctx, &symbolonv1.WriteRequest{Commands: cs})
	if err == nil {
		t.Fatal("written without a database")
	}
}

func rowCount(ctx context.Context, e *env, sql string, args ...any) (n int, err error) {
	return n, e.db.Admin.QueryRow(ctx, sql, args...).Scan(&n)
}

// TestWriteRefusals: what the contract does not allow is refused before anything is done.
func TestWriteRefusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := e.signUp("alice")
	put := func() *symbolonv1.Command {
		return command(t, symbolonv1connect.AccountServicePutEnvelopeProcedure,
			&symbolonv1.PutEnvelopeRequest{EnvelopeId: randBytes(16), Recipient: []byte("r"), Payload: []byte("p")})
	}
	list := &symbolonv1.Query{Method: symbolonv1connect.SharingServiceListVaultsProcedure}
	for name, m := range map[string]*symbolonv1.WriteRequest{
		"no command":  {Queries: []*symbolonv1.Query{list}},
		"65":          {Commands: slices.Repeat([]*symbolonv1.Command{put()}, 65)},
		"a read":      {Commands: []*symbolonv1.Command{put(), {Method: list.GetMethod()}}},
		"a Write":     {Commands: []*symbolonv1.Command{{Method: symbolonv1connect.SyncServiceWriteProcedure}}},
		"65 queries":  {Commands: []*symbolonv1.Command{put()}, Queries: slices.Repeat([]*symbolonv1.Query{list}, 65)},
		"an encoding": {Commands: []*symbolonv1.Command{put(), {Method: put().GetMethod(), Request: []byte{0xff}}}},
	} {
		_, err := c.sync.Write(ctx, m)
		expect(t, name, err, connect.CodeInvalidArgument)
	}
	if n := must(rowCount(ctx, e, "select count(*) from app.envelopes where account_id = $1", c.account)); n != 0 {
		t.Fatalf("%d envelopes", n)
	}
}

// TestWriteLimits: every command and every query counts against the limit per client address.
func TestWriteLimits(t *testing.T) {
	limit := ratelimit.New(0, 4)
	e := newEnvWith(t, func(cfg *api.Config) { cfg.Requests = limit })
	c := e.signUp("alice")
	write := func(commands, queries int) error {
		m := &symbolonv1.WriteRequest{}
		for range commands {
			m.Commands = append(m.Commands, command(t, symbolonv1connect.AccountServicePutEnvelopeProcedure,
				&symbolonv1.PutEnvelopeRequest{EnvelopeId: randBytes(16), Recipient: []byte("r"), Payload: []byte("p")}))
		}
		for range queries {
			m.Queries = append(m.Queries, &symbolonv1.Query{Method: symbolonv1connect.SharingServiceListVaultsProcedure})
		}
		_, err := c.sync.Write(context.Background(), m)
		return err
	}
	expect(t, "2 of 4", write(2, 1), 0)
	expect(t, "3 of 2", write(1, 3), connect.CodeResourceExhausted)
	if n := must(rowCount(context.Background(), e, "select count(*) from app.envelopes where account_id = $1", c.account)); n != 2 {
		t.Fatalf("%d envelopes", n)
	}
}

// TestWriteRaces: devices that write to the same vaults never get anything but done or a lost race, and a lost race leaves
// nothing behind.
func TestWriteRaces(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := e.signUp("alice")
	var vaults []store.ID
	for range 2 {
		v, cs := vaultCommands(t, nil)
		must(c.sync.Write(ctx, &symbolonv1.WriteRequest{Commands: cs}))
		vaults = append(vaults, v)
	}
	var done atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 10 {
				var cs []*symbolonv1.Command
				for _, v := range vaults {
					heads := must(c.vault.GetHeads(ctx, &symbolonv1.GetHeadsRequest{VaultId: v[:]})).GetHeads()
					last := heads[len(heads)-1]
					cs = append(cs, command(t, symbolonv1connect.VaultServicePutHeadProcedure, &symbolonv1.PutHeadRequest{VaultId: v[:],
						LogSeq: new(uint64(0)), Seq: last.GetSeq() + 1, PrevHash: last.GetHeadHash(), HeadHash: randBytes(32), Head: []byte{byte(i)}}))
				}
				_, err := c.sync.Write(ctx, &symbolonv1.WriteRequest{Commands: cs})
				switch code(err) {
				case 0:
					done.Add(1)
				case connect.CodeAborted, connect.CodeAlreadyExists, connect.CodeFailedPrecondition:
				default:
					t.Errorf("got %v", err)
				}
			}
		})
	}
	wg.Wait()
	for _, v := range vaults {
		if n := must(rowCount(ctx, e, "select count(*) from app.vault_heads where vault_id = $1", v)); int64(n) != done.Load()+1 {
			t.Errorf("%d heads after %d writes", n, done.Load())
		}
	}
	if done.Load() == 0 {
		t.Error("nobody won")
	}
}
