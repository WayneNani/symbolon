package api_test

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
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
		"too long":  {{Method: list.GetMethod(), Request: randBytes(257)}},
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
