package harness_test

// The network of a simulated device (simulation_test.go): it can be down, lose a request or an answer, let another
// device act between two calls and end the process at any call.

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

var (
	errSimLink    = errors.New("simulation: connection lost")
	errSimSession = errors.New("simulation: the session of this device was ended")
)

const opRevokeAuthority harness.Op = "RevokeAuthority"

// simFault is something that happens once, at a call of an operation.
type simFault struct {
	op   harness.Op // "" any
	skip int        // calls of op before it
	kind simFaultKind
	race func() // simRace: what another device does before the call
}

type simFaultKind string

const (
	simLost       simFaultKind = "request lost"
	simAnswerLost simFaultKind = "answer lost"
	simDown       simFaultKind = "offline from here"
	simCrash      simFaultKind = "process ends before"
	simCrashAfter simFaultKind = "process ends after"
	simRace       simFaultKind = "race"
)

// simLink is the transport of a device over the harness server.
type simLink struct {
	sync.Transport
	x       *simDevice
	offline bool
	fault   *simFault
	crashed bool // the process ended: sim.run recovers the panic
}

func (l *simLink) call(op harness.Op, do func() error) error {
	w := l.x.w
	f := l.fault
	hit := f != nil && (f.op == "" || f.op == op)
	if hit && f.skip > 0 {
		f.skip--
		hit = false
	}
	if hit {
		l.fault = nil
		w.t.Logf("    %s: %s at %s", l.x.name, f.kind, op)
		w.stats[string(f.kind)]++
		switch f.kind {
		case simRace:
			f.race()
		case simDown:
			l.offline = true
		case simLost:
			return errSimLink
		case simCrash:
			l.crash()
		case simAnswerLost, simCrashAfter:
		}
	}
	if l.offline {
		return errSimLink
	}
	if !w.lying && !l.x.twin && w.ended[l.x.authority()] {
		return errSimSession // an honest server ends the sessions of a revoked authority (05 RV-5)
	}
	err := do()
	if err != nil {
		w.t.Logf("    %s: %s: %v", l.x.name, op, err)
	}
	if hit && f.kind == simAnswerLost {
		return errSimLink
	}
	if hit && f.kind == simCrashAfter {
		l.crash()
	}
	return err
}

func (l *simLink) crash() {
	l.crashed = true
	panic("simulation: the process ends")
}

func (l *simLink) GetLog(ctx context.Context, id logs.LogID, from uint64) (out [][]byte, err error) {
	err = l.call(harness.OpGetLog, func() (err error) { out, err = l.Transport.GetLog(ctx, id, from); return err })
	return out, err
}

func (l *simLink) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	return l.call(harness.OpAppendLog, func() error {
		err := l.Transport.AppendLog(ctx, id, e)
		if err == nil {
			l.x.w.crossed(l.x, id)
		}
		return err
	})
}

func (l *simLink) CreateVault(ctx context.Context, v logs.ID) error {
	return l.call(harness.OpCreateVault, func() error { return l.Transport.CreateVault(ctx, v) })
}

func (l *simLink) GetHeads(ctx context.Context, v logs.ID, from uint64) (out sync.HeadPage, err error) {
	err = l.call(harness.OpGetHeads, func() (err error) { out, err = l.Transport.GetHeads(ctx, v, from); return err })
	return out, err
}

func (l *simLink) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	return l.call(harness.OpPutHead, func() error {
		err := l.Transport.PutHead(ctx, v, h)
		if err == nil {
			l.x.w.signed[items.Hash(h.Hash)] = l.x
			l.x.w.crossed(l.x, logs.LogID{Kind: logs.KindVault, ID: v})
		}
		return err
	})
}

func (l *simLink) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) (out []sync.BlobData, err error) {
	err = l.call(harness.OpGetBlobs, func() (err error) { out, err = l.Transport.GetBlobs(ctx, v, refs); return err })
	return out, err
}

func (l *simLink) PutBlobs(ctx context.Context, v logs.ID, b ...sync.BlobData) error {
	return l.call(harness.OpPutBlobs, func() error { return l.Transport.PutBlobs(ctx, v, b...) })
}

func (l *simLink) PutEnvelope(ctx context.Context, e sync.Envelope) (n uint64, err error) {
	err = l.call(harness.OpPutEnvelope, func() (err error) { n, err = l.Transport.PutEnvelope(ctx, e); return err })
	return n, err
}

func (l *simLink) GetEnvelopes(ctx context.Context, r []byte, after uint64) (out []sync.Envelope, err error) {
	err = l.call(harness.OpGetEnvelopes, func() (err error) { out, err = l.Transport.GetEnvelopes(ctx, r, after); return err })
	return out, err
}

func (l *simLink) ListVaults(ctx context.Context) (out []sync.Membership, err error) {
	err = l.call(harness.OpListVaults, func() (err error) { out, err = l.Transport.ListVaults(ctx); return err })
	return out, err
}

func (l *simLink) ListVaultMembers(ctx context.Context, v logs.ID) (out []sync.Membership, err error) {
	err = l.call(harness.OpListVaultMembers, func() (err error) { out, err = l.Transport.ListVaultMembers(ctx, v); return err })
	return out, err
}

func (l *simLink) SetVaultMember(ctx context.Context, v, a logs.ID, role string, at uint64) error {
	return l.call(harness.OpSetVaultMember, func() error {
		err := l.Transport.SetVaultMember(ctx, v, a, role, at)
		if w := l.x.w; err == nil { // a lying server gets the roles of the older log that it shows (05 RV-9)
			w.oldRole[[2]logs.ID{v, a}] = w.lying && at+1 < uint64(len(w.past[0].log(logs.KindVault, v)))
		}
		return err
	})
}

func (l *simLink) PutVaultEnvelope(ctx context.Context, v, a logs.ID, seq uint64, p []byte) (n uint64, err error) {
	err = l.call(harness.OpPutVaultEnvelope, func() (err error) {
		n, err = l.Transport.PutVaultEnvelope(ctx, v, a, seq, p)
		return err
	})
	return n, err
}

func (l *simLink) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) (out []sync.Envelope, err error) {
	err = l.call(harness.OpGetVaultEnvelopes, func() (err error) {
		out, err = l.Transport.GetVaultEnvelopes(ctx, v, after)
		return err
	})
	return out, err
}

func (l *simLink) PutGossip(ctx context.Context, rec []byte) error {
	return l.call(harness.OpPutGossip, func() error { return l.Transport.PutGossip(ctx, rec) })
}

func (l *simLink) GetGossip(ctx context.Context) (out [][]byte, err error) {
	err = l.call(harness.OpGetGossip, func() (err error) { out, err = l.Transport.GetGossip(ctx); return err })
	return out, err
}

// RevokeAuthority implements sync.RevocationTransport: the server ends the sessions of an authority (05 RV-5).
func (l *simLink) RevokeAuthority(_ context.Context, id logs.ID) error {
	return l.call(opRevokeAuthority, func() error { l.x.w.ended[id] = true; return nil })
}

// crossed notes the vaults where a write of an account and a rotation of its identity crossed (03 AN-2): the server took
// an object signed with the identity before the rotation, and the rotating device had not seen it when it rotated. No
// client can tell that from a forgery with the old identity, so the vault waits for a decision of its admins.
func (w *sim) crossed(x *simDevice, id logs.LogID) {
	h := w.past[0]
	switch id.Kind {
	case logs.KindVault:
		if x.d.Log().Epoch().Epoch < h.identity(x.account) {
			w.waits[id.ID] = true
		}
	case logs.KindAccount:
		l := h.log(logs.KindAccount, x.account)
		if len(l) == 0 || l[len(l)-1].Type != logs.TypeRotate {
			return
		}
		st := x.stored()
		for _, v := range append([]logs.ID{x.personal()}, w.vaults...) {
			if h.unseen(st, v, x.account) {
				w.waits[v] = true
			}
		}
	}
}

// unseen reports whether a vault holds objects of an account that a stored state does not cover.
func (h *simHistory) unseen(st *sync.ClientState, v, account logs.ID) bool {
	mark, _ := vaultMark(st, v)
	for _, e := range h.log(logs.KindVault, v) {
		if e.Seq > mark.Seq && slices.ContainsFunc(e.Signers, func(s logs.Signer) bool { return s.Account == account }) {
			return true
		}
	}
	hs, has := simHeadOf(st, v)
	for _, c := range h.chain(v) {
		if (!has || c.head.Seq > hs.Seq) && logs.ID(c.head.Author.Account) == account {
			return true
		}
	}
	return false
}

// identity is the identity epoch of an account.
func (h *simHistory) identity(account logs.ID) uint64 {
	n := uint64(0)
	for _, e := range h.log(logs.KindAccount, account) {
		if e.Type == logs.TypeRotate {
			n++
		}
	}
	return n
}

// simHistory is what a server holds, decoded independently of core/sync: the reference of the properties. The store
// only grows, so decoded entries and heads are kept.
type simHistory struct {
	back  *memserver.Server
	org   logs.ID
	logs  map[logs.LogID][]*logs.Entry
	heads map[logs.ID][]simHead
}

// simHead is a head of the chain with the triples it stands for.
type simHead struct {
	head    items.Head
	hash    items.Hash
	changes []items.Triple
	triples []items.Triple
}

func newSimHistory(back *memserver.Server, org logs.ID) *simHistory {
	return &simHistory{back: back, org: org, logs: map[logs.LogID][]*logs.Entry{}, heads: map[logs.ID][]simHead{}}
}

func (h *simHistory) log(kind logs.Kind, id logs.ID) []*logs.Entry {
	k := logs.LogID{Kind: kind, ID: id}
	for _, raw := range h.back.Log(k)[len(h.logs[k]):] {
		e, err := logs.Decode(raw)
		if err != nil {
			panic(err) // only clients of the simulation write
		}
		h.logs[k] = append(h.logs[k], e)
	}
	return h.logs[k]
}

func (h *simHistory) chain(v logs.ID) []simHead {
	for _, raw := range h.back.Heads(v)[len(h.heads[v]):] {
		rec, err := sync.DecodeHeadRecord(raw)
		if err != nil {
			panic(err)
		}
		sh, err := items.DecodeSignedHead(rec.Head)
		if err != nil {
			panic(err)
		}
		next := simHead{head: sh.Head, hash: sh.HeadHash, changes: rec.Changes}
		if n := len(h.heads[v]); n > 0 {
			next.triples = slices.Clone(h.heads[v][n-1].triples)
		}
		for _, c := range rec.Changes {
			i, found := slices.BinarySearchFunc(next.triples, c, func(a, b items.Triple) int {
				return slices.Compare(a.Item[:], b.Item[:])
			})
			if found {
				next.triples[i] = c
			} else {
				next.triples = slices.Insert(next.triples, i, c)
			}
		}
		h.heads[v] = append(h.heads[v], next)
	}
	return h.heads[v]
}

// holds reports whether the history has a position of a log.
func (h *simHistory) holds(kind logs.Kind, id logs.ID, ref logs.LogRef) bool {
	l := h.log(kind, id)
	return ref.Seq < uint64(len(l)) && l[ref.Seq].Ref() == ref
}
