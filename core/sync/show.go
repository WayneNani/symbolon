package sync

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// What a client shows its user about vaults whose log names heads (04 HD-11, HD-12, 05 RV-9): the heads that a removal
// makes usable, and a chain that contradicts an entry of the log. Nothing here is a decision: the operations check again
// whatever was shown.

// HeadsOf returns the heads of a vault that wait for the anchor of one of accounts (AN-1), by seq: removing or demoting
// the account makes them usable up to the end that the entry names (RV-9), so the admin sees them before. An account that
// cannot write any more has none here: only a release accepts its heads (HD-3, ReleasableVault). It reads only
// signatures, no content (HD-12). A chain that does not validate is its error; the removal itself can still go on.
func (e *Engine) HeadsOf(ctx context.Context, vault ID, accounts []ID) ([]WaitingHead, error) {
	var out []WaitingHead
	err := e.run(ctx, func(w *ClientState) error {
		l, err := e.servedVault(ctx, w, vault)
		if err != nil {
			return err
		}
		st := e.vault(vault).state
		cur, _ := st.Head()
		page, err := e.cfg.Transport.GetHeads(ctx, vault, cur.Seq)
		if err != nil {
			return err
		}
		l = l.Whole()
		auth := NewAuthority(resolver{e})
		auth.AddVault(l)
		return e.recheck(ctx, w, func() error {
			heads, err := headsAfter(st, page)
			if err != nil {
				return err
			}
			ws, err := st.WaitingHeads(auth, heads)
			if err != nil {
				return err
			}
			var found []WaitingHead
			for _, h := range ws {
				if slices.Contains(accounts, ID(h.Account)) && canWrite(lastRole(l, ID(h.Account))) {
					found = append(found, WaitingHead{Account: ID(h.Account), Seq: h.Seq})
				}
			}
			out = found
			return nil
		})
	})
	return out, err
}

// Contradiction is a vault whose heads stopped at an entry of its log (HD-11). The device drops nothing by itself: what it
// accepted stays readable as long as it holds the content, nothing is written, and the way out is a new vault (OI-335).
type Contradiction struct {
	Vault ID
	Entry uint64           // the vault-log position of the entry
	By    []ID             // the accounts that signed it
	Named logs.HeadBinding // the head it names
	Own   logs.HeadBinding // the last head this device accepted
	// Short: the server ends the chain before the named head. Nothing that was accepted is in doubt; newer changes are
	// missing.
	Short bool
	// Items are the accepted items whose accepted revision is not the one of the named head, if Known. They are only as
	// complete as the served chain allows: without a chain that proves the content of the named head, Known is false.
	Items []ID
	Known bool
}

// Contradicted explains the failed sync err of a vault: false if no entry of the vault log stopped its heads. A server that
// serves no head at all for a contradicted chain is recognised as well, by the accepted head alone. A vault that this
// client may not use (mayUse) is never explained like this: the caller keeps a contradicted vault readable.
func (e *Engine) Contradicted(ctx context.Context, vault ID, err error) (Contradiction, bool) {
	if !e.mayUse(vault) {
		return Contradiction{}, false
	}
	v := e.vault(vault)
	var b *items.BarrierError
	if !errors.As(err, &b) {
		// Only a contradiction counts: a chain that is merely behind the log may not have been fetched.
		if own := v.state.CheckBarriers(e.auth); !errors.As(own, &b) || !errors.Is(own, items.ErrFork) {
			return Contradiction{}, false
		}
	}
	en, held := v.log.Entry(b.Barrier.Seq)
	if !held {
		return Contradiction{}, false // an error of another engine
	}
	c := Contradiction{Vault: vault, Entry: en.Seq, Named: logs.BoundHead(en), Own: ownEnd(v.state),
		Short: errors.Is(b, items.ErrMissing)}
	for _, s := range en.Signers {
		c.By = append(c.By, s.Account)
	}
	if !b.Own || c.Short {
		c.Known = true // a served head contradicts, or is missing: every accepted one stands
		return c, true
	}
	named, known := e.triplesAt(ctx, vault, b.Barrier.Head)
	if !known {
		return c, true
	}
	c.Known = true
	for _, t := range v.state.Triples() {
		if !slices.Contains(named, t) {
			c.Items = append(c.Items, ID(t.Item))
		}
	}
	return c, true
}

// mayUse reports whether the held copies of the logs let this client use a vault, whatever stopped its last sync: the
// org's policy (13 PO-4…PO-6, 24 IP-17), the own temporary grant (15 TG-5) and the own role.
func (e *Engine) mayUse(vault ID) bool {
	if _, err := e.HeldPolicy(vault); err != nil {
		return false
	}
	if _, expired := e.OwnGrant(vault); expired {
		return false
	}
	l := e.vault(vault).log
	r, _ := l.RoleAt(e.ownAccount(), l.Head())
	return r != logs.RoleNone
}

// ownEnd names the accepted head.
func ownEnd(st *items.VaultState) logs.HeadBinding {
	cur, some := st.Head()
	if !some {
		return logs.NoHead()
	}
	return logs.BindHead(logs.HeadRef{Seq: cur.Seq, Hash: Hash(cur.Hash)})
}

// triplesAt returns the triples of a named head from the served chain (none for the empty chain), or false if the server
// does not prove them.
func (e *Engine) triplesAt(ctx context.Context, vault ID, named *items.HeadRef) ([]items.Triple, bool) {
	if named == nil {
		return nil, true
	}
	page, _ := e.cfg.Transport.GetHeads(ctx, vault, 0) // empty after an error
	recs, _ := decodeRecords(page.Records)             // nil if one does not decode: nothing is proved then
	steps := make([]items.Step, 0, len(recs))
	for _, r := range recs {
		steps = append(steps, r.step())
	}
	return items.TriplesAt(steps, *named)
}

// BlobSource serves item revisions: a Transport, or the device's own offline copy (07 CS-18).
type BlobSource interface {
	GetBlobs(ctx context.Context, vault ID, refs []BlobRef) ([]BlobData, error)
}

// FetchAccepted loads the contents of accepted revisions that this engine lacks, from the server and then from copies: a
// chain that stops (HD-11) or that the server withholds must not make unreadable what the device accepted. A content is
// taken only for an accepted triple with its hash. It returns how many are still missing.
func (e *Engine) FetchAccepted(ctx context.Context, vault ID, copies ...BlobSource) int {
	v := e.vault(vault)
	triples := v.state.Triples()
	have := acceptedBlobs(triples, v.blobs)
	for _, from := range append([]BlobSource{e.cfg.Transport}, copies...) {
		var refs []BlobRef
		for _, t := range triples {
			if _, held := have[t.Blob]; !held {
				refs = append(refs, blobRef(t))
			}
		}
		if len(refs) == 0 {
			break
		}
		got, _ := from.GetBlobs(ctx, vault, refs) // a source that fails gives nothing; the next one is asked
		for _, b := range got {
			have[items.Hash(crypto.Hash(b.Bytes))] = b.Bytes
		}
	}
	v.blobs = acceptedBlobs(triples, have)
	missing := 0
	for _, t := range triples {
		if _, held := have[t.Blob]; !held {
			missing++
		}
	}
	return missing
}
