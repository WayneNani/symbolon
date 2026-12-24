// Package harness is the malicious-server test harness (spec/harness.md). Server forwards every call of its clients
// to an honest memserver and applies a list of mutations to the requests and responses it selects: flipping bits,
// swapping, moving, dropping, injecting, replaying and rewriting objects, rolling the store back, and routing some
// clients to a forked store. Several simulated clients share one Server; each is identified by name and keeps its
// own client state (core/sync). The attack scenarios of spec/06-attack-matrix.md are the tests of this package.
package harness

import (
	"bytes"
	"context"
	stdsync "sync"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// Op names a Transport method.
type Op string

// Transport operations.
const (
	OpGetLog                   Op = "GetLog"
	OpAppendLog                Op = "AppendLog"
	OpCreateVault              Op = "CreateVault"
	OpGetHeads                 Op = "GetHeads"
	OpPutHead                  Op = "PutHead"
	OpGetBlobs                 Op = "GetBlobs"
	OpPutBlob                  Op = "PutBlob"
	OpPutEnvelope              Op = "PutEnvelope"
	OpGetEnvelopes             Op = "GetEnvelopes"
	OpFetchRecovery            Op = "FetchRecovery"
	OpOpenPairingWindow        Op = "OpenPairingWindow"
	OpCreatePairing            Op = "CreatePairing"
	OpGetPairingRequest        Op = "GetPairingRequest"
	OpCompletePairing          Op = "CompletePairing"
	OpTakePairingResponse      Op = "TakePairingResponse"
	OpCreateConfirmation       Op = "CreateConfirmation"
	OpGetConfirmationRequest   Op = "GetConfirmationRequest"
	OpCompleteConfirmation     Op = "CompleteConfirmation"
	OpTakeConfirmationResponse Op = "TakeConfirmationResponse"
	OpPutGossip                Op = "PutGossip"
	OpGetGossip                Op = "GetGossip"
	OpListVaults               Op = "ListVaults"
	OpSetVaultMember           Op = "SetVaultMember"
	OpListVaultMembers         Op = "ListVaultMembers"
	OpPutVaultEnvelope         Op = "PutVaultEnvelope"
	OpGetVaultEnvelopes        Op = "GetVaultEnvelopes"
	OpPutMachineEnvelope       Op = "PutMachineEnvelope"
	OpCreateOrg                Op = "CreateOrg"
	OpListOrgs                 Op = "ListOrgs"
	OpSetOrgMember             Op = "SetOrgMember"
	OpCreateOrgInvite          Op = "CreateOrgInvite"
	OpRedeemOrgInvite          Op = "RedeemOrgInvite"
	OpListOrgInvites           Op = "ListOrgInvites"
	// Share links (spec/08): not part of sync.Transport; see Server.ShareLinks.
	OpCreateShareLink Op = "CreateShareLink"
	OpRevokeShareLink Op = "RevokeShareLink"
	OpOpenShareLink   Op = "OpenShareLink"
	// Email confirmation (spec/18 §10): the code requests of both link kinds.
	OpSendShareLinkCode   Op = "SendShareLinkCode"
	OpSendRequestLinkCode Op = "SendRequestLinkCode"
	// Request links (spec/18): not part of sync.Transport; see Server.RequestLinks.
	OpCreateRequestLink       Op = "CreateRequestLink"
	OpRevokeRequestLink       Op = "RevokeRequestLink"
	OpOpenRequestLink         Op = "OpenRequestLink"
	OpSubmitRequestLink       Op = "SubmitRequestLink"
	OpRequestInbox            Op = "RequestInbox"
	OpDeleteRequestSubmission Op = "DeleteRequestSubmission"
	// Transparency log (spec/20, transparency.go).
	OpGetTreeHead         Op = "GetTreeHead"
	OpGetTreeLeaves       Op = "GetTreeLeaves"
	OpGetConsistencyProof Op = "GetConsistencyProof"
)

// Call is one transport call as mutations see it.
type Call struct {
	Client string
	Op     Op
	Kind   logs.Kind // log kind (GetLog, AppendLog)
	ID     logs.ID   // log, vault, pairing or confirmation id
}

// Payload is what a mutation edits: the objects of a response, or of a write request before it is forwarded.
// Bytes holds log entries, head records, gossip records and rendezvous messages; Blobs and Envelopes hold item
// revisions and envelopes with their metadata. A write whose payload a mutation empties is dropped (the client sees
// success).
// End is the end of the head chain that a GetHeads answer states. If the records are edited and End is not, the last
// record that is served is stated: a server that lies does so consistently.
type Payload struct {
	Bytes     [][]byte
	Blobs     []sync.BlobData
	Envelopes []sync.Envelope
	End       logs.HeadBinding
}

// objects returns pointers to every byte string of the payload, in order.
func (p *Payload) objects() []*[]byte {
	var out []*[]byte
	for i := range p.Bytes {
		out = append(out, &p.Bytes[i])
	}
	for i := range p.Blobs {
		out = append(out, &p.Blobs[i].Bytes)
	}
	for i := range p.Envelopes {
		out = append(out, &p.Envelopes[i].Payload)
	}
	return out
}

// Sel selects calls: by client names (none: every client), operation ("": every operation), log kind and id
// (zero: any).
type Sel struct {
	Clients []string
	Op      Op
	Kind    logs.Kind
	ID      logs.ID
}

func (s Sel) match(c Call) bool {
	if len(s.Clients) > 0 && !contains(s.Clients, c.Client) {
		return false
	}
	if s.Op != "" && s.Op != c.Op {
		return false
	}
	if s.Kind != "" && s.Kind != c.Kind {
		return false
	}
	return s.ID == logs.ID{} || s.ID == c.ID
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Mutation is one lie of the server: Edit rewrites the payloads of the selected calls, Route sends the selected
// calls to another store view (rollback, fork).
type Mutation struct {
	Name  string
	Sel   Sel
	Edit  func(c Call, p *Payload)
	Route func(c Call, account logs.ID) sync.Transport
	Head  func(c Call, h *tlog.Served) // rewrites a served tree head (transparency.go)
}

// Server is the harness server. It is safe for concurrent use.
type Server struct {
	mu    stdsync.Mutex
	back  *memserver.Server
	muts  []Mutation
	calls []Call
}

// New returns a harness server over an honest backend.
func New(back *memserver.Server) *Server { return &Server{back: back} }

// Backend returns the honest store (for direct manipulation of stored state).
func (s *Server) Backend() *memserver.Server { return s.back }

// Add installs mutations; they apply in order.
func (s *Server) Add(m ...Mutation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.muts = append(s.muts, m...)
}

// Reset removes every mutation (the server becomes honest again).
func (s *Server) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.muts = nil
}

// Calls returns the calls made so far.
func (s *Server) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

// Client returns the transport of a named client with a session of account.
func (s *Server) Client(name string, account logs.ID) sync.Transport {
	return &client{s: s, name: name, account: account}
}

type client struct {
	s       *Server
	name    string
	account logs.ID
}

var _ sync.Transport = (*client)(nil)

// begin records a call and returns the transport it goes to (the last matching route, or the honest backend).
func (c *client) begin(op Op, kind logs.Kind, id logs.ID) (Call, sync.Transport) {
	call := Call{Client: c.name, Op: op, Kind: kind, ID: id}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	c.s.calls = append(c.s.calls, call)
	var t sync.Transport = c.s.back.Session(c.account)
	for _, m := range c.s.muts {
		if m.Route != nil && m.Sel.match(call) {
			t = m.Route(call, c.account)
		}
	}
	return call, t
}

// edit applies the matching edits to a payload.
func (c *client) edit(call Call, p *Payload) {
	c.s.mu.Lock()
	muts := append([]Mutation(nil), c.s.muts...)
	c.s.mu.Unlock()
	for _, m := range muts {
		if m.Edit != nil && m.Sel.match(call) {
			m.Edit(call, p)
		}
	}
}

func (c *client) bytesOut(call Call, out [][]byte, err error) ([][]byte, error) {
	if err != nil {
		return nil, err
	}
	p := &Payload{Bytes: out}
	c.edit(call, p)
	return p.Bytes, nil
}

// one edits a single-object write and reports the (possibly rewritten) object, or false if it was dropped.
func (c *client) one(call Call, b []byte) ([]byte, bool) {
	p := &Payload{Bytes: [][]byte{b}}
	c.edit(call, p)
	if len(p.Bytes) == 0 {
		return nil, false
	}
	return p.Bytes[0], true
}

func (c *client) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	call, t := c.begin(OpGetLog, id.Kind, id.ID)
	out, err := t.GetLog(ctx, id, from)
	return c.bytesOut(call, out, err)
}

func (c *client) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	call, t := c.begin(OpAppendLog, id.Kind, id.ID)
	b, ok := c.one(call, e.Bytes)
	if !ok {
		return nil
	}
	e.Bytes = b
	return t.AppendLog(ctx, id, e)
}

func (c *client) CreateVault(ctx context.Context, v logs.ID) error {
	_, t := c.begin(OpCreateVault, logs.KindVault, v)
	return t.CreateVault(ctx, v)
}

func (c *client) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	call, t := c.begin(OpGetHeads, logs.KindVault, v)
	page, err := t.GetHeads(ctx, v, from)
	if err != nil {
		return sync.HeadPage{}, err
	}
	p := &Payload{Bytes: page.Records, End: page.End}
	c.edit(call, p)
	if p.End == page.End {
		p.End = EndOf(p.Bytes, page.End)
	}
	page.Records, page.End = p.Bytes, p.End
	return page, nil
}

// EndOf returns the head that the last of the head records holds, or other if it does not decode.
func EndOf(records [][]byte, other logs.HeadBinding) logs.HeadBinding {
	if len(records) == 0 {
		return other
	}
	rec, err := sync.DecodeHeadRecord(records[len(records)-1])
	if err != nil {
		return other
	}
	h, err := items.DecodeSignedHead(rec.Head)
	if err != nil {
		return other
	}
	return logs.BindHead(logs.HeadRef{Seq: h.Head.Seq, Hash: logs.Hash(h.HeadHash)})
}

func (c *client) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	call, t := c.begin(OpPutHead, logs.KindVault, v)
	b, ok := c.one(call, h.Record)
	if !ok {
		return nil
	}
	h.Record = b
	return t.PutHead(ctx, v, h)
}

func (c *client) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	call, t := c.begin(OpGetBlobs, logs.KindVault, v)
	out, err := t.GetBlobs(ctx, v, refs)
	if err != nil {
		return nil, err
	}
	p := &Payload{Blobs: out}
	c.edit(call, p)
	return p.Blobs, nil
}

func (c *client) PutBlob(ctx context.Context, v logs.ID, b sync.BlobData) error {
	call, t := c.begin(OpPutBlob, logs.KindVault, v)
	p := &Payload{Blobs: []sync.BlobData{b}}
	c.edit(call, p)
	if len(p.Blobs) == 0 {
		return nil
	}
	return t.PutBlob(ctx, v, p.Blobs[0])
}

func (c *client) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	call, t := c.begin(OpPutEnvelope, logs.KindAccount, c.account)
	p := &Payload{Envelopes: []sync.Envelope{e}}
	c.edit(call, p)
	if len(p.Envelopes) == 0 {
		return 0, nil
	}
	return t.PutEnvelope(ctx, p.Envelopes[0])
}

func (c *client) GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	call, t := c.begin(OpGetEnvelopes, logs.KindAccount, c.account)
	out, err := t.GetEnvelopes(ctx, recipient, after)
	if err != nil {
		return nil, err
	}
	p := &Payload{Envelopes: out}
	c.edit(call, p)
	return p.Envelopes, nil
}

func (c *client) FetchRecovery(ctx context.Context, handle string) (sync.RecoveryMaterial, error) {
	call, t := c.begin(OpFetchRecovery, logs.KindAccount, logs.ID{})
	m, err := t.FetchRecovery(ctx, handle)
	if err != nil {
		return m, err
	}
	p := &Payload{Bytes: m.Entries, Envelopes: m.Envelopes}
	c.edit(call, p)
	m.Entries, m.Envelopes = p.Bytes, p.Envelopes
	return m, nil
}

func (c *client) rendezvousIn(op Op, id logs.ID, msg []byte) (sync.Transport, []byte, bool) {
	call, t := c.begin(op, "", id)
	b, ok := c.one(call, msg)
	return t, b, ok
}

func (c *client) rendezvousOut(call Call, msg []byte) []byte {
	b, ok := c.one(call, msg)
	if !ok {
		return nil
	}
	return b
}

func (c *client) OpenPairingWindow(ctx context.Context) error {
	_, t := c.begin(OpOpenPairingWindow, "", logs.ID{})
	return t.OpenPairingWindow(ctx)
}

func (c *client) CreatePairing(ctx context.Context, pid, account logs.ID, request []byte) ([]byte, error) {
	t, b, ok := c.rendezvousIn(OpCreatePairing, pid, request)
	if !ok {
		return make([]byte, 32), nil
	}
	return t.CreatePairing(ctx, pid, account, b)
}

func (c *client) GetPairingRequest(ctx context.Context, pid logs.ID) ([]byte, error) {
	call, t := c.begin(OpGetPairingRequest, "", pid)
	out, err := t.GetPairingRequest(ctx, pid)
	if err != nil {
		return nil, err
	}
	return c.rendezvousOut(call, out), nil
}

func (c *client) CompletePairing(ctx context.Context, pid logs.ID, response []byte) error {
	t, b, ok := c.rendezvousIn(OpCompletePairing, pid, response)
	if !ok {
		return nil
	}
	return t.CompletePairing(ctx, pid, b)
}

func (c *client) TakePairingResponse(ctx context.Context, pid logs.ID, poll []byte) (bool, []byte, error) {
	call, t := c.begin(OpTakePairingResponse, "", pid)
	ready, out, err := t.TakePairingResponse(ctx, pid, poll)
	if err != nil || !ready {
		return ready, out, err
	}
	return true, c.rendezvousOut(call, out), nil
}

func (c *client) CreateConfirmation(ctx context.Context, cid logs.ID, request []byte) ([]byte, error) {
	t, b, ok := c.rendezvousIn(OpCreateConfirmation, cid, request)
	if !ok {
		return make([]byte, 32), nil
	}
	return t.CreateConfirmation(ctx, cid, b)
}

func (c *client) GetConfirmationRequest(ctx context.Context, cid logs.ID) ([]byte, error) {
	call, t := c.begin(OpGetConfirmationRequest, "", cid)
	out, err := t.GetConfirmationRequest(ctx, cid)
	if err != nil {
		return nil, err
	}
	return c.rendezvousOut(call, out), nil
}

func (c *client) CompleteConfirmation(ctx context.Context, cid logs.ID, response []byte) error {
	t, b, ok := c.rendezvousIn(OpCompleteConfirmation, cid, response)
	if !ok {
		return nil
	}
	return t.CompleteConfirmation(ctx, cid, b)
}

func (c *client) TakeConfirmationResponse(ctx context.Context, cid logs.ID, poll []byte) (bool, []byte, error) {
	call, t := c.begin(OpTakeConfirmationResponse, "", cid)
	ready, out, err := t.TakeConfirmationResponse(ctx, cid, poll)
	if err != nil || !ready {
		return ready, out, err
	}
	return true, c.rendezvousOut(call, out), nil
}

func (c *client) PutGossip(ctx context.Context, rec []byte) error {
	call, t := c.begin(OpPutGossip, logs.KindAccount, c.account)
	b, ok := c.one(call, rec)
	if !ok {
		return nil
	}
	return t.PutGossip(ctx, b)
}

func (c *client) GetGossip(ctx context.Context) ([][]byte, error) {
	call, t := c.begin(OpGetGossip, logs.KindAccount, c.account)
	out, err := t.GetGossip(ctx)
	return c.bytesOut(call, out, err)
}

func (c *client) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	_, t := c.begin(OpListVaults, logs.KindVault, logs.ID{})
	return t.ListVaults(ctx)
}

func (c *client) ListVaultMembers(ctx context.Context, v logs.ID) ([]sync.Membership, error) {
	_, t := c.begin(OpListVaultMembers, logs.KindVault, v)
	return t.ListVaultMembers(ctx, v)
}

func (c *client) SetVaultMember(ctx context.Context, v, account logs.ID, role string, logSeq uint64) error {
	_, t := c.begin(OpSetVaultMember, logs.KindVault, v)
	return t.SetVaultMember(ctx, v, account, role, logSeq)
}

// putEnvelope edits a TK envelope before it is forwarded; an emptied payload drops the write.
func (c *client) putEnvelope(call Call, payload []byte, put func([]byte) (uint64, error)) (uint64, error) {
	p := &Payload{Envelopes: []sync.Envelope{{Payload: payload}}}
	c.edit(call, p)
	if len(p.Envelopes) == 0 {
		return 0, nil
	}
	return put(p.Envelopes[0].Payload)
}

func (c *client) PutVaultEnvelope(ctx context.Context, v, account logs.ID, logSeq uint64, payload []byte) (uint64, error) {
	call, t := c.begin(OpPutVaultEnvelope, logs.KindVault, v)
	return c.putEnvelope(call, payload, func(b []byte) (uint64, error) { return t.PutVaultEnvelope(ctx, v, account, logSeq, b) })
}

func (c *client) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	call, t := c.begin(OpGetVaultEnvelopes, logs.KindVault, v)
	out, err := t.GetVaultEnvelopes(ctx, v, after)
	if err != nil {
		return nil, err
	}
	p := &Payload{Envelopes: out}
	c.edit(call, p)
	return p.Envelopes, nil
}

func (c *client) PutMachineEnvelope(ctx context.Context, v, m logs.ID, logSeq uint64, payload []byte) (uint64, error) {
	call, t := c.begin(OpPutMachineEnvelope, logs.KindVault, v)
	return c.putEnvelope(call, payload, func(b []byte) (uint64, error) { return t.PutMachineEnvelope(ctx, v, m, logSeq, b) })
}

func (c *client) CreateOrg(ctx context.Context, org logs.ID) error {
	_, t := c.begin(OpCreateOrg, logs.KindOrg, org)
	return t.CreateOrg(ctx, org)
}

func (c *client) ListOrgs(ctx context.Context) ([]sync.Membership, error) {
	_, t := c.begin(OpListOrgs, logs.KindOrg, logs.ID{})
	return t.ListOrgs(ctx)
}

func (c *client) SetOrgMember(ctx context.Context, org, account logs.ID, role string) error {
	_, t := c.begin(OpSetOrgMember, logs.KindOrg, org)
	return t.SetOrgMember(ctx, org, account, role)
}

func (c *client) CreateOrgInvite(ctx context.Context, org, invite logs.ID, tokenHash logs.Hash) error {
	_, t := c.begin(OpCreateOrgInvite, logs.KindOrg, org)
	return t.CreateOrgInvite(ctx, org, invite, tokenHash)
}

func (c *client) RedeemOrgInvite(ctx context.Context, org logs.ID, secret []byte) error {
	_, t := c.begin(OpRedeemOrgInvite, logs.KindOrg, org)
	return t.RedeemOrgInvite(ctx, org, secret)
}

func (c *client) ListOrgInvites(ctx context.Context, org logs.ID) ([]sync.OrgInvite, error) {
	_, t := c.begin(OpListOrgInvites, logs.KindOrg, org)
	return t.ListOrgInvites(ctx, org)
}

// ---- Mutations (spec/harness.md) ----

// at resolves an index (negative counts from the end) into objs, or -1.
func at(i, n int) int {
	if i < 0 {
		i += n
	}
	if i < 0 || i >= n {
		return -1
	}
	return i
}

// Flip flips mask in byte pos of object index of the selected payloads (LP05). Negative indices count from the end.
func Flip(sel Sel, index, pos int, mask byte) Mutation {
	return Mutation{Name: "Flip", Sel: sel, Edit: func(_ Call, p *Payload) {
		objs := p.objects()
		i := at(index, len(objs))
		if i < 0 {
			return
		}
		b := bytes.Clone(*objs[i])
		j := at(pos, len(b))
		if j < 0 {
			return
		}
		b[j] ^= mask
		*objs[i] = b
	}}
}

// Swap swaps the contents of objects i and j (BW05, LP02, DL01, BW02).
func Swap(sel Sel, i, j int) Mutation {
	return Mutation{Name: "Swap", Sel: sel, Edit: func(_ Call, p *Payload) {
		objs := p.objects()
		a, b := at(i, len(objs)), at(j, len(objs))
		if a < 0 || b < 0 {
			return
		}
		*objs[a], *objs[b] = *objs[b], *objs[a]
	}}
}

// Move serves, for a request of revision to in the selected vault, the stored revision from of vault src (BW04,
// IT-1: a revision under another vault, item or revision).
func Move(sel Sel, back *memserver.Server, src logs.ID, from, to sync.BlobRef) Mutation {
	return Mutation{Name: "Move", Sel: sel, Edit: func(_ Call, p *Payload) {
		b, ok := back.Blob(src, from)
		if !ok {
			return
		}
		for i := range p.Blobs {
			if p.Blobs[i].Item == to.Item && p.Blobs[i].Rev == to.Rev {
				p.Blobs[i].Bytes = b
				return
			}
		}
		p.Blobs = append(p.Blobs, sync.BlobData{Item: to.Item, Rev: to.Rev, Bytes: b})
	}}
}

// Drop omits the objects for which drop returns true (R14, XC-4): entries, head records, blobs, envelopes, gossip,
// or a write.
func Drop(sel Sel, drop func(i int, b []byte) bool) Mutation {
	return Mutation{Name: "Drop", Sel: sel, Edit: func(_ Call, p *Payload) {
		p.Bytes = keep(p.Bytes, func(i int, b []byte) bool { return !drop(i, b) })
		var blobs []sync.BlobData
		for i, b := range p.Blobs {
			if !drop(i, b.Bytes) {
				blobs = append(blobs, b)
			}
		}
		p.Blobs = blobs
		var envs []sync.Envelope
		for i, e := range p.Envelopes {
			if !drop(i, e.Payload) {
				envs = append(envs, e)
			}
		}
		p.Envelopes = envs
	}}
}

func keep(list [][]byte, ok func(int, []byte) bool) [][]byte {
	var out [][]byte
	for i, b := range list {
		if ok(i, b) {
			out = append(out, b)
		}
	}
	return out
}

// DropAll omits every object of the selected payloads.
func DropAll(sel Sel) Mutation { return Drop(sel, func(int, []byte) bool { return true }) }

// Rollback serves the selected reads from the store as it was n writes before the mutation was created,
// consistently across logs, heads, blobs, envelopes and gossip (R9, HD-2).
func Rollback(sel Sel, back *memserver.Server, n int) Mutation {
	limit := max(back.Writes()-n, 1)
	return Mutation{Name: "Rollback", Sel: sel, Route: func(_ Call, account logs.ID) sync.Transport {
		return back.Session(account).AsOf(limit)
	}}
}

// Fork routes the selected clients to another store, a branch with a diverging, individually valid history (FR-2,
// FR-4, F1, XC-2). With adversary keys a scenario builds the branch by writing to it directly.
func Fork(clients []string, branch *memserver.Server) Mutation {
	return Mutation{Name: "Fork", Sel: Sel{Clients: clients}, Route: func(_ Call, account logs.ID) sync.Transport {
		return branch.Session(account)
	}}
}

// Inject inserts obj at index (negative: from the end, -1 appends) into the byte objects of the selected payloads
// (G3, R11, BW02, BW08, C1).
func Inject(sel Sel, index int, obj []byte) Mutation {
	return Mutation{Name: "Inject", Sel: sel, Edit: func(_ Call, p *Payload) {
		i := index
		if i < 0 {
			i += len(p.Bytes) + 1
		}
		i = min(max(i, 0), len(p.Bytes))
		p.Bytes = append(p.Bytes[:i:i], append([][]byte{obj}, p.Bytes[i:]...)...)
	}}
}

// InjectEnvelope adds an envelope to the selected envelope responses.
func InjectEnvelope(sel Sel, e sync.Envelope) Mutation {
	return Mutation{Name: "InjectEnvelope", Sel: sel, Edit: func(_ Call, p *Payload) {
		p.Envelopes = append(p.Envelopes, e)
	}}
}

// Serve replaces the byte objects of the selected payloads by objs (a forged log or head chain).
func Serve(sel Sel, objs [][]byte) Mutation {
	return Mutation{Name: "Serve", Sel: sel, Edit: func(_ Call, p *Payload) { p.Bytes = objs }}
}

// SubstituteKey replaces every occurrence of old (a bundle, genesis kid or AccountRef encoding) by repl in the
// selected payloads (G4, LP07, DL02, BW09).
func SubstituteKey(sel Sel, old, repl []byte) Mutation {
	return Mutation{Name: "SubstituteKey", Sel: sel, Edit: func(_ Call, p *Payload) {
		for _, o := range p.objects() {
			*o = bytes.ReplaceAll(*o, old, repl)
		}
	}}
}

// CopyAuthority serves a fake account log that reuses a genuine authority bundle (AB-2) in place of the selected
// account log.
func CopyAuthority(sel Sel, fake [][]byte) Mutation {
	m := Serve(sel, fake)
	m.Name = "CopyAuthority"
	return m
}

// ReSign rewrites the signatures of the log entry at index with fn (adds, removes, duplicates or reorders them, H2).
func ReSign(sel Sel, index int, fn func(*logs.Entry) *logs.Entry) Mutation {
	return Mutation{Name: "ReSign", Sel: sel, Edit: func(_ Call, p *Payload) {
		i := at(index, len(p.Bytes))
		if i < 0 {
			return
		}
		e, err := logs.Decode(p.Bytes[i])
		if err != nil {
			return
		}
		p.Bytes[i] = fn(e).Encode()
	}}
}

// Downgrade rewrites the format version "v" of every object, and of the maps nested in it, to version (G5,
// BW10–BW12).
func Downgrade(sel Sel, version uint64) Mutation {
	return Mutation{Name: "Downgrade", Sel: sel, Edit: func(_ Call, p *Payload) {
		for _, o := range p.objects() {
			*o = rewrite(*o, func(m map[any]any, depth int) {
				if _, ok := m["v"]; ok && depth < 3 {
					m["v"] = version
				}
			})
		}
	}}
}

// Replay serves old in place of object index (DL01, C2).
func Replay(sel Sel, index int, old []byte) Mutation {
	return Mutation{Name: "Replay", Sel: sel, Edit: func(_ Call, p *Payload) {
		objs := p.objects()
		if i := at(index, len(objs)); i >= 0 {
			*objs[i] = bytes.Clone(old)
		}
	}}
}

// ChangeParam sets the field at path (map keys from the top) to value in every object (BW07, SL-2).
func ChangeParam(sel Sel, path []string, value any) Mutation {
	return Mutation{Name: "ChangeParam", Sel: sel, Edit: func(_ Call, p *Payload) {
		for _, o := range p.objects() {
			*o = rewrite(*o, func(m map[any]any, depth int) {
				if depth != len(path)-1 {
					return
				}
				if _, ok := m[path[depth]]; ok {
					m[path[depth]] = value
				}
			}, path...)
		}
	}}
}

// StaleIdentity withholds the entries of the selected account log from seq on (a peer's rotate and everything
// after, AN-1, AN-2).
func StaleIdentity(sel Sel, seq uint64) Mutation {
	sel.Op, sel.Kind = OpGetLog, logs.KindAccount
	return Mutation{Name: "StaleIdentity", Sel: sel, Edit: func(_ Call, p *Payload) {
		p.Bytes = keep(p.Bytes, func(_ int, b []byte) bool {
			e, err := logs.Decode(b)
			return err != nil || e.Seq < seq
		})
	}}
}

// Pairing rewrites the rendezvous messages of the selected pairing or confirmation calls (C2, F1: PR-1, PR-2,
// CF-1…CF-3).
func Pairing(sel Sel, fn func([]byte) []byte) Mutation {
	return Mutation{Name: "Pairing", Sel: sel, Edit: func(_ Call, p *Payload) {
		for i := range p.Bytes {
			p.Bytes[i] = fn(p.Bytes[i])
		}
	}}
}

// ShareLinks are the share-link calls of a named client (spec/08 §5): Create and Revoke act for account (an empty
// write payload drops the call, so the client sees success, as with every write); Open is the recipient's fetch,
// whose response Payload.Bytes is [meta, blob]. A response edited to fewer than two objects is withheld content.
type ShareLinks struct{ c *client }

// shareLinkStore is what memserver sessions (and routed branches) offer for share links.
type shareLinkStore interface {
	CreateShareLink(ctx context.Context, id logs.ID, meta, blob, verifier, mail []byte) error
	RevokeShareLink(ctx context.Context, id logs.ID) error
	OpenShareLink(ctx context.Context, id logs.ID, access []byte, code string) (meta, blob []byte, err error)
	SendShareLinkCode(ctx context.Context, id logs.ID, access, mailKey []byte) error
}

// ShareLinks returns the share-link calls of a named client with a session of account (zero for a recipient).
func (s *Server) ShareLinks(name string, account logs.ID) *ShareLinks {
	return &ShareLinks{c: &client{s: s, name: name, account: account}}
}

func (l *ShareLinks) store(op Op, id logs.ID) (Call, shareLinkStore) {
	call, t := l.c.begin(op, "", id)
	return call, t.(shareLinkStore)
}

// Create stores a share (meta, ciphertext and verifier pass through the edits as [meta, blob, verifier]).
func (l *ShareLinks) Create(ctx context.Context, id logs.ID, meta, blob, verifier []byte) error {
	call, t := l.store(OpCreateShareLink, id)
	p := &Payload{Bytes: [][]byte{meta, blob, verifier}}
	l.c.edit(call, p)
	if len(p.Bytes) != 3 {
		return nil
	}
	return t.CreateShareLink(ctx, id, p.Bytes[0], p.Bytes[1], p.Bytes[2], nil)
}

// CreateWithMail stores a share with email (spec/18 §10); the payload is [meta, blob, verifier, mail].
func (l *ShareLinks) CreateWithMail(ctx context.Context, id logs.ID, meta, blob, verifier, mail []byte) error {
	call, t := l.store(OpCreateShareLink, id)
	p := &Payload{Bytes: [][]byte{meta, blob, verifier, mail}}
	l.c.edit(call, p)
	if len(p.Bytes) != 4 {
		return nil
	}
	return t.CreateShareLink(ctx, id, p.Bytes[0], p.Bytes[1], p.Bytes[2], p.Bytes[3])
}

// SendCode is the recipient's code request (spec/18 MC-5); a mutation that empties the payload [mail_key] drops it.
func (l *ShareLinks) SendCode(ctx context.Context, id logs.ID, access, mailKey []byte) error {
	call, t := l.store(OpSendShareLinkCode, id)
	k, ok := l.c.one(call, mailKey)
	if !ok {
		return nil
	}
	return t.SendShareLinkCode(ctx, id, access, k)
}

// Revoke ends a share; a mutation that empties the payload makes the server ignore the revocation.
func (l *ShareLinks) Revoke(ctx context.Context, id logs.ID) error {
	call, t := l.store(OpRevokeShareLink, id)
	if _, ok := l.c.one(call, id[:]); !ok {
		return nil
	}
	return t.RevokeShareLink(ctx, id)
}

// Open is the recipient's fetch through the mutations.
func (l *ShareLinks) Open(ctx context.Context, id logs.ID, access []byte) (meta, blob []byte, err error) {
	return l.OpenWithCode(ctx, id, access, "")
}

// OpenWithCode is the fetch of a share with email, with the mailed code (spec/18 MC-6).
func (l *ShareLinks) OpenWithCode(ctx context.Context, id logs.ID, access []byte, code string) (meta, blob []byte, err error) {
	call, t := l.store(OpOpenShareLink, id)
	m, b, err := t.OpenShareLink(ctx, id, access, code)
	if err != nil {
		return nil, nil, err
	}
	out, _ := l.c.bytesOut(call, [][]byte{m, b}, nil)
	if len(out) < 2 {
		return nil, nil, nil
	}
	return out[0], out[1], nil
}

// rewrite decodes b as CBOR, applies fn to every map (with its depth; along path only, if a path is given) and
// re-encodes it canonically. Undecodable input is returned unchanged.
func rewrite(b []byte, fn func(m map[any]any, depth int), path ...string) []byte {
	var v any
	if err := cbor.Unmarshal(b, &v); err != nil {
		return b
	}
	walk(v, 0, fn, path)
	out, err := cbor.Marshal(v)
	if err != nil {
		return b
	}
	return out
}

func walk(v any, depth int, fn func(map[any]any, int), path []string) {
	m, ok := v.(map[any]any)
	if !ok {
		return
	}
	fn(m, depth)
	if len(path) > 0 {
		if depth+1 < len(path) {
			walk(m[path[depth]], depth+1, fn, path)
		}
		return
	}
	for _, c := range m {
		walk(c, depth+1, fn, path)
	}
}
