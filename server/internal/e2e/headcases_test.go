package e2e_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/testing/harness/headcases"
)

// TestRule_SY10_Server runs the decisions about the two chains of a vault and about the mirror's log positions (04 SY-10,
// 05 RV-9) through the client, TLS and the API against Postgres; testing/harness/headcases runs the same on memserver.
func TestRule_SY10_Server(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.newAccount("alice"), w.newAccount("bob"), w.newAccount("carol")
	org, peer := logs.NewID(), bob.d.Log().Account()
	ok(t, alice.s.CreateOrg(w.ctx, org))
	_, err := w.db.Admin.Exec(w.ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')", org, peer)
	ok(t, err)
	headcases.Run(t, headcases.Server{Admin: alice.s, Stranger: carol.s, Peer: peer, LoseHeads: func(vault logs.ID, keep uint64) {
		_, err := w.db.Admin.Exec(w.ctx, "delete from app.vault_heads where vault_id = $1 and seq >= $2", vault, keep)
		ok(t, err)
	}})
}
