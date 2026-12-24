package headcases_test

import (
	"context"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/headcases"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestRule_SY10_Memserver runs the shared decisions against the server of the engine tests; the real server runs them in
// server/internal/e2e.
func TestRule_SY10_Memserver(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	admin, peer, org, secret := s.Session(logs.ID{1}), s.Session(logs.ID{2}), logs.ID{3}, []byte("secret")
	for _, err := range []error{
		admin.CreateOrg(ctx, org),
		admin.CreateOrgInvite(ctx, org, logs.NewID(), sync.InviteHash(secret)),
		peer.RedeemOrgInvite(ctx, org, secret),
		admin.SetOrgMember(ctx, org, logs.ID{2}, memserver.OrgMember),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	headcases.Run(t, headcases.Server{Admin: admin, Stranger: s.Session(logs.ID{4}), Peer: logs.ID{2}, LoseHeads: s.LoseHeads})
}
