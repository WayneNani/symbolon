package api_test

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
)

// TestRule_SY10_API: the forms of a head binding that the contract accepts, the refusal as a lost race, and what a
// client of before (no head, no position) can and cannot do. The decisions themselves: testing/harness/headcases.
func TestRule_SY10_API(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	vault := vaultOf(alice)
	must(alice.vault.PutHead(ctx, req(&symbolonv1.PutHeadRequest{VaultId: vault[:], HeadHash: make([]byte, 32), Head: []byte("h")})))
	log := must(alice.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]}))).Msg.GetEntries()
	prev := log[0].GetEntryHash()
	appendNaming := func(h *symbolonv1.HeadBinding) error {
		entry, hash := appendEntry(1, prev)
		_, err := alice.vault.AppendVaultLogEntry(ctx, req(&symbolonv1.AppendVaultLogEntryRequest{VaultId: vault[:], Entry: entry, Head: h}))
		if err == nil {
			prev = hash
		}
		return err
	}
	zero, big := new(uint64(0)), new(uint64(1)<<63)
	for _, tc := range []struct {
		name string
		head *symbolonv1.HeadBinding
		want connect.Code
	}{
		{"a seq without a hash", &symbolonv1.HeadBinding{Seq: zero}, connect.CodeInvalidArgument},
		{"a hash without a seq", &symbolonv1.HeadBinding{Hash: make([]byte, 32)}, connect.CodeInvalidArgument},
		{"a short hash", &symbolonv1.HeadBinding{Seq: zero, Hash: make([]byte, 31)}, connect.CodeInvalidArgument},
		{"a seq beyond the range", &symbolonv1.HeadBinding{Seq: big, Hash: make([]byte, 32)}, connect.CodeInvalidArgument},
		{"the empty chain", &symbolonv1.HeadBinding{}, connect.CodeAborted},
		{"another head", &symbolonv1.HeadBinding{Seq: zero, Hash: randBytes(32)}, connect.CodeAborted},
	} {
		expect(t, tc.name, appendNaming(tc.head), tc.want)
	}

	// A client of before: heads and roles without a position while no entry names a head.
	org := randID()
	must(alice.share.CreateOrg(ctx, req(&symbolonv1.CreateOrgRequest{OrgId: org[:]})))
	must(e.db.Admin.Exec(ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')", org, bob.account))
	put := func(seq uint64, logSeq *uint64) error {
		hash := make([]byte, 32)
		hash[0] = byte(seq)
		p := make([]byte, 32)
		p[0] = byte(seq - 1)
		_, err := alice.vault.PutHead(ctx, req(&symbolonv1.PutHeadRequest{VaultId: vault[:], Seq: seq, PrevHash: p, HeadHash: hash,
			Head: []byte("h"), LogSeq: logSeq}))
		return err
	}
	role := func(role string, logSeq *uint64) error {
		_, err := alice.share.SetVaultMember(ctx, req(&symbolonv1.SetVaultMemberRequest{VaultId: vault[:], AccountId: bob.account[:],
			Role: role, LogSeq: logSeq}))
		return err
	}
	expect(t, "head without a position", put(1, nil), 0)
	expect(t, "role without a position", role("read", nil), 0)
	expect(t, "position beyond the log", role("write", new(uint64(1))), connect.CodeAborted)
	expect(t, "position beyond the range", role("write", big), connect.CodeInvalidArgument)
	expect(t, "head position beyond the range", put(2, big), connect.CodeInvalidArgument)

	end := make([]byte, 32)
	end[0] = 1
	expect(t, "an entry names the end", appendNaming(&symbolonv1.HeadBinding{Seq: new(uint64(1)), Hash: end}), 0)
	expect(t, "head without a position after it", put(2, nil), connect.CodeAborted)
	expect(t, "head for a position before it", put(2, zero), connect.CodeAborted)
	expect(t, "head for its position", put(2, new(uint64(1))), 0)
	expect(t, "role without a position after it", role("", nil), connect.CodeAborted)
	expect(t, "role from its position", role("", new(uint64(1))), 0)
	expect(t, "role from before", role("read", zero), connect.CodeAborted)

	if res := must(alice.vault.GetHeads(ctx, req(&symbolonv1.GetHeadsRequest{VaultId: vault[:]}))); !res.Msg.GetBindsHeads() {
		t.Error("the server does not state that it checks both chains")
	}
}
