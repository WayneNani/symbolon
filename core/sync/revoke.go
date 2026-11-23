package sync

import (
	"context"
	"errors"
	"slices"
)

// Server-side revocation of removed authorities (05 RV-5, 07 §2 revocations, OI-140). Clients refuse a removed
// authority by the account log alone; its server sessions and passkey credentials end only when the removing client
// revokes it at the server. That client stages the authorities to revoke before it uploads the removal
// (StageRevocations), revokes them right after the upload, before re-anchoring other logs, and retries what is left on
// every later run (RevokeRemoved). The validated account log alone decides what is revoked.

// RevocationTransport revokes an authority of the own account at the server: it ends the authority's sessions and
// removes its passkey credentials (05 §4 step 9, §6 step 4). *client.Session implements it.
type RevocationTransport interface {
	RevokeAuthority(ctx context.Context, authority ID) error
}

// StageRevocations persists authorities to revoke at the server in one state write (CS-4), before the entries that
// remove them are uploaded, so that the revocation survives a failure of the rest of the operation. Staging none
// writes nothing.
func (e *Engine) StageRevocations(authorities []ID) error {
	if len(authorities) == 0 {
		return nil
	}
	return e.run(context.Background(), func(w *ClientState) error {
		for _, a := range authorities {
			w.Revocations = upsert(w.Revocations, a, idKey)
		}
		return nil
	})
}

// Revocations returns the authorities still to revoke at the server (RV-5), sorted.
func (e *Engine) Revocations() []ID { return slices.Clone(e.st.Revocations) }

// RevokeRemoved performs the pending revocations (RV-5), decided by the validated account log of the replica: an
// authority it shows removed is revoked at the server; one it shows active or does not know (its removal never
// landed) is dropped without a request. A revocation the server answers with ErrNotFound (revoked already) is done; one it
// refuses otherwise is kept for a later run, and the others still complete. It persists the progress and returns
// the number of authorities revoked and the errors met.
func (e *Engine) RevokeRemoved(ctx context.Context, t RevocationTransport) (int, error) {
	n := 0
	var errs []error
	err := e.run(ctx, func(w *ClientState) error {
		for _, a := range slices.Clone(w.Revocations) {
			done, err := e.revokeOne(ctx, t, a)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if done {
				n++
			}
			w.Revocations = slices.DeleteFunc(w.Revocations, func(id ID) bool { return id == a })
		}
		return nil
	})
	return n, errors.Join(append(errs, err)...)
}

// revokeOne revokes one staged authority if the validated account log shows it removed and reports whether it was
// revoked; no error means the authority leaves the staged list.
func (e *Engine) revokeOne(ctx context.Context, t RevocationTransport, authority ID) (bool, error) {
	a, ok := e.cfg.Account.Log().Authority(authority)
	if !ok {
		return false, nil
	}
	if !a.Removed {
		return false, nil
	}
	err := t.RevokeAuthority(ctx, authority)
	if errors.Is(err, ErrNotFound) {
		return true, nil
	}
	return true, err // on an error the caller keeps the revocation
}

func idKey(id ID) []byte { return id[:] }
