// Package memserver is an honest in-memory Symbolon server for the malicious-server harness (spec/harness.md). It
// stores opaque bytes and enforces the same server-side rules as server/ (server/README.md): one write per log
// position, head position, item revision and id; sequence continuity (seq n needs seq n − 1 with the stated hash,
// item rev n needs rev n − 1); vault log and head chain checked in one step (04 SY-10); roles set only from the newest
// log position (05 RV-9); vault roles for reads and writes; size limits; pairing and confirmation rendezvous
// with one request and one response per id, a poll token and a 10-minute lifetime; pairing requests only while an
// existing device of the account holds its pairing window open (05 PR-11); and the rate limits as counters (8
// pairing requests per window, 10 recovery fetches per account and hour). It never inspects content, so honest
// flows succeed and every lie is the harness's doing.
//
// Emergency access (spec/12 §8) follows server/ except for the sign-in gate (emergency.go). Access requests (spec/15
// §4) follow server/ (access.go).
//
// Share links (spec/08 §5) follow server/: strict meta, expiry, view limit, deletion with the last view, lock after
// 10 wrong access secrets, revocation by the owner (sharelink.go).
//
// Attachments and purge (spec/04 §4.1, TR-5) follow server/ too (attach.go): padded chunk sizes, order, uploader,
// commit, vault and account quota, purge of the older revisions and the item's attachments.
//
// Sharing (phase 2) follows server/ as well: another account's log is readable only for co-members of a vault or
// org and for authors of log entries and heads in the caller's vaults and orgs; org logs are read by org members and
// written by org owners and admins; vault and org membership is a mirror that clients set (a new vault member must
// share an org with the admin, org membership starts with a redeemed invitation); TK envelopes go to member accounts
// and are read by their recipient only.
//
// Deviations, documented: uncommitted attachment uploads are never deleted (server/: after 24 hours); FetchRecovery returns the newest envelope per 32-byte recipient tag (server/ selects the
// account's registered recovery authorities); machine envelopes need only a server-side role of the machine in the
// vault (SetRole) instead of a GrantMachine row.
//
// Push subscriptions (spec/17 §4) follow server/ except for the origin match (push.go).
//
// The IdP policy (spec/24) follows server/ with the deviations listed in idp.go.
//
// Every write gets a sequence number; a Session limited by AsOf reads the store as it was after that write, which
// the harness uses for consistent rollbacks.
package memserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"maps"
	"slices"
	stdsync "sync"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// Server limits (api/symbolon/v1).
const (
	MaxEntry       = 1 << 20
	MaxHead        = 64 << 10
	MaxBlob        = 1<<20 + 64<<10
	MaxEnvelope    = 320 << 10
	MaxRecipient   = 64
	MaxRequest     = 16 << 10
	MaxResponse    = 384 << 10
	MaxGossip      = 128 << 10
	RendezvousTTL  = 600
	MaxOpenPairing = 8
	RecoveryLimit  = 10
	RecoveryWindow = 3600
)

// Vault roles (server-side copy, set by CreateVault and SetRole).
const (
	RoleRead  = "read"
	RoleWrite = "write"
	RoleAdmin = "admin"
)

type record struct {
	w      int
	author logs.ID
	seq    uint64
	prev   *logs.Hash
	hash   logs.Hash
	bytes  []byte
	bound  logs.HeadBinding // vault-log entries: the head the entry names (SY-10)
}

type blob struct {
	w     int
	bytes []byte
}

type envelope struct {
	w int
	e sync.Envelope
}

type vault struct {
	roles       map[logs.ID]string
	heads       []record
	blobs       map[sync.BlobRef]blob
	envelopes   []shareEnvelope
	attachments map[logs.ID]*attachment
	former      map[logs.ID]uint64 // former member → readable prefix of its account log for the members (former.go)
	positions   map[logs.ID]uint64 // account → log position of its last accepted role, also of removed ones (05 RV-9)
}

// shareEnvelope is a TK envelope of a vault addressed to an account or a machine.
type shareEnvelope struct {
	w         int
	recipient logs.ID
	machine   bool
	e         sync.Envelope
}

type org struct {
	roles     map[logs.ID]string
	invites   []invite
	proposals []*relayed // relay.go
}

type invite struct {
	id       logs.ID
	hash     logs.Hash
	expires  uint64
	redeemed logs.ID
	at       uint64
}

type acct struct {
	envelopes []envelope
	gossip    []blob
	recovery  []uint64
}

type rendezvous struct {
	kind     string
	account  logs.ID
	request  []byte
	poll     [crypto.HashSize]byte
	response []byte
	done     bool
	window   uint64 // the pairing window it was created in (pairings)
	expires  uint64
}

// pairingWindow is an account's open pairing window (05 PR-11): the pairing requests created in it count against
// MaxOpenPairing. Every opening is a new window (server/: opened_at).
type pairingWindow struct{ id, expires uint64 }

// Server is the honest in-memory server. It is safe for concurrent use.
type Server struct {
	mu      stdsync.Mutex
	now     func() uint64
	writes  int
	logs    map[logs.LogID][]record
	vaults  map[logs.ID]*vault
	accts   map[logs.ID]*acct
	handles map[string]logs.ID
	rdv     map[logs.ID]*rendezvous
	windows map[logs.ID]pairingWindow
	opened  uint64 // pairing windows opened so far
	orgs    map[logs.ID]*org
	owners  map[logs.ID]logs.ID // machine id → owner account (RegisterMachine)
	links   map[logs.ID]*shareLink
	// request links (requestlink.go)
	reqLinks map[logs.ID]*requestLink
	cursor   uint64
	// account deletion and audit per fetch (privacy.go)
	access  []AccessRecord
	deleted map[logs.ID]bool
	past    map[logs.ID]map[logs.ID]bool   // account → every vault and org it was ever a member of
	former  map[logs.ID]map[logs.ID]uint64 // reader → former co-member → readable prefix of its log (former.go)
	quota   Quota
	// emergency access (emergency.go)
	emSetups   map[[32]byte]*emSetup
	emRequests map[logs.ID]*emRequest
	// access requests (access.go)
	requests []*accessReq
	// agent requests (agent.go)
	agentReqs    []*agentReq
	agentBundles map[logs.ID]*crypto.Bundle
	// push subscriptions (push.go)
	pushOrigins []string
	push        map[pushKey]sync.PushSubscription
	// email confirmation (mail.go)
	noMail   bool
	mails    []Mail
	mailJobs []mailJob
	// transparency log (tlog.go)
	tree       []tleaf
	records    []treeRecord
	tlogOrigin string
	cosigners  []tlog.Cosigner
	// IdP policy (idp.go)
	idp *idpState
	// rpID is the configured RP ID that GetRelyingParty reports (02 RI-8); empty is rpid.Default.
	rpID string
}

// New returns an empty server with the given clock (seconds).
func New(now func() uint64) *Server {
	return &Server{now: now, logs: map[logs.LogID][]record{}, vaults: map[logs.ID]*vault{}, accts: map[logs.ID]*acct{},
		handles: map[string]logs.ID{}, rdv: map[logs.ID]*rendezvous{}, windows: map[logs.ID]pairingWindow{}, orgs: map[logs.ID]*org{},
		owners: map[logs.ID]logs.ID{}, links: map[logs.ID]*shareLink{}, deleted: map[logs.ID]bool{},
		past: map[logs.ID]map[logs.ID]bool{}, former: map[logs.ID]map[logs.ID]uint64{},
		quota:    Quota{Vault: DefaultVaultQuota, Account: DefaultAccountQuota},
		emSetups: map[[32]byte]*emSetup{}, emRequests: map[logs.ID]*emRequest{}, push: map[pushKey]sync.PushSubscription{},
		reqLinks: map[logs.ID]*requestLink{}, agentBundles: map[logs.ID]*crypto.Bundle{}, idp: newIdPState()}
}

// Writes returns the number of successful writes so far.
func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

// SetHandle registers the handle of an account (for FetchRecovery).
func (s *Server) SetHandle(account logs.ID, handle string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handles[handle] = account
}

// SetRole sets an account's server-side role in a vault ("" removes it). Phase 2 adds the RPCs for this.
func (s *Server) SetRole(v, account logs.ID, role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vd, ok := s.vaults[v]
	if !ok {
		return
	}
	if role == "" {
		if _, member := vd.roles[account]; member {
			delete(vd.roles, account)
			s.leftVault(vd, account)
		}
		return
	}
	vd.roles[account] = role
	s.remember(account, v)
}

// LoseHeads drops the heads of a vault from number keep on, as a server restored from a backup does.
func (s *Server) LoseHeads(v logs.ID, keep uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if vd, ok := s.vaults[v]; ok && keep < uint64(len(vd.heads)) {
		vd.heads = vd.heads[:keep:keep]
	}
}

// Envelopes returns every envelope and wrap stored for an account (for assertions).
func (s *Server) Envelopes(account logs.ID) []sync.Envelope {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []sync.Envelope
	for _, e := range s.acct(account).envelopes {
		out = append(out, e.e)
	}
	return out
}

// Session returns a transport bound to an authenticated session of account.
func (s *Server) Session(account logs.ID) *Session { return &Session{s: s, account: account} }

// SetRPID configures the RP ID the server reports (SYMBOLON_RP_ID); a malicious server may report any value.
func (s *Server) SetRPID(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rpID = id
}

// RelyingParty reports the configured RP ID (GetRelyingParty, 02 RI-8): public, no account data.
func (c *Session) RelyingParty(context.Context) (string, error) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if c.s.rpID == "" {
		return rpid.Default, nil
	}
	return c.s.rpID, nil
}

func (s *Server) acct(id logs.ID) *acct {
	a, ok := s.accts[id]
	if !ok {
		a = &acct{}
		s.accts[id] = a
	}
	return a
}

func (s *Server) write() int {
	s.writes++
	return s.writes
}

// Session is a sync.Transport of one account's session. A Session from AsOf reads the store as it was after a
// given write.
type Session struct {
	s         *Server
	account   logs.ID
	authority logs.ID // zero: a session without a device authority (push.go)
	limit     int
	key       []byte // session public key, created on first use (idp.go)
}

var _ sync.Transport = (*Session)(nil)

// AsOf returns a session that reads the store as it was after write w (writes still go to the current store).
func (c *Session) AsOf(w int) *Session {
	return &Session{s: c.s, account: c.account, authority: c.authority, limit: w}
}

// Account returns the session's account.
func (c *Session) Account() logs.ID { return c.account }

func (c *Session) visible(w int) bool {
	if c.limit == 0 {
		return true
	}
	return w <= c.limit
}

func (c *Session) lock() func() {
	c.s.mu.Lock()
	return c.s.mu.Unlock
}

// GetLog implements sync.Transport.
func (c *Session) GetLog(_ context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	defer c.lock()()
	limit, err := c.mayRead(id)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	genesisOnly := c.invitedIn(id)
	for _, r := range c.s.logs[id] {
		if genesisOnly && r.seq > 0 {
			break
		}
		if r.seq >= limit {
			break
		}
		if r.seq >= from && c.visible(r.w) {
			out = append(out, bytes.Clone(r.bytes))
		}
	}
	return out, nil
}

// member checks that the caller may read (or, with write, write heads and blobs of) a vault. A vault that does
// not exist yet reads as empty.
func (c *Session) member(v logs.ID, write bool) error {
	vd, ok := c.s.vaults[v]
	if !ok {
		if write {
			return sync.ErrNotFound
		}
		return nil
	}
	r, ok := vd.roles[c.account]
	if !ok {
		return sync.ErrForbidden
	}
	if write && r == RoleRead {
		return sync.ErrForbidden
	}
	return c.idpVault(v)
}

// AppendLog implements sync.Transport.
func (c *Session) AppendLog(_ context.Context, id logs.LogID, e sync.Append) error {
	defer c.lock()()
	if len(e.Bytes) > MaxEntry {
		return sync.ErrTooLarge
	}
	switch id.Kind {
	case logs.KindAccount:
		if id.ID != c.account {
			return sync.ErrForbidden
		}
	case logs.KindVault:
		vd, ok := c.s.vaults[id.ID]
		if !ok {
			return sync.ErrNotFound
		}
		if vd.roles[c.account] != RoleAdmin {
			return sync.ErrForbidden
		}
		if err := c.idpVault(id.ID); err != nil {
			return err
		}
	default:
		o, ok := c.s.orgs[id.ID]
		if !ok {
			return sync.ErrForbidden
		}
		if !orgWriter(o.roles[c.account]) {
			return sync.ErrForbidden
		}
		if err := c.idpOrg(id.ID); err != nil {
			return err
		}
	}
	list := c.s.logs[id]
	if e.Seq < uint64(len(list)) && list[e.Seq].hash == e.Hash && bytes.Equal(list[e.Seq].bytes, e.Bytes) {
		return nil // a repeated request
	}
	if err := next(list, e.Seq, e.Prev); err != nil {
		return err
	}
	if !e.Head.IsZero() {
		if id.Kind != logs.KindVault {
			return sync.ErrInvalid
		}
		if !endsAt(c.s.vaults[id.ID].heads, e.Head) {
			return sync.ErrConflict
		}
	}
	w := c.s.write()
	c.s.logs[id] = append(list, record{w: w, author: c.account, seq: e.Seq, prev: e.Prev, hash: e.Hash,
		bytes: bytes.Clone(e.Bytes), bound: e.Head})
	if id.Kind == logs.KindAccount {
		c.s.appendLeaf(w, id.ID, e.Seq, e.Hash)
	}
	return nil
}

// endsAt reports whether a head chain ends exactly at the head that an entry names (SY-10).
func endsAt(heads []record, b logs.HeadBinding) bool {
	ref, named := b.Head()
	if !named {
		return len(heads) == 0
	}
	n := len(heads)
	return n > 0 && heads[n-1].seq == ref.Seq && heads[n-1].hash == ref.Hash
}

// fits reports whether a head agrees with every stored entry of the vault log that names a head s (SY-10): at a position
// after the head's own, the head is numbered s at most and is that head if it has its number; at one before or equal, it
// is numbered above s.
func fits(entries []record, h sync.HeadAppend) bool {
	for _, en := range entries {
		if en.bound.IsZero() {
			continue
		}
		ref, named := en.bound.Head()
		after := !named || h.Seq > ref.Seq
		if en.seq <= h.LogSeq {
			if !after {
				return false
			}
			continue
		}
		if after || (h.Seq == ref.Seq && h.Hash != ref.Hash) {
			return false
		}
	}
	return true
}

// next checks one write per position and continuity for the next record of a chain.
func next(list []record, seq uint64, prev *logs.Hash) error {
	n := uint64(len(list))
	if seq < n {
		return sync.ErrConflict
	}
	if seq > n {
		return sync.ErrSequence
	}
	if (seq == 0) != (prev == nil) {
		return sync.ErrSequence
	}
	if seq > 0 && *prev != list[seq-1].hash {
		return sync.ErrSequence
	}
	return nil
}

// CreateVault implements sync.Transport.
func (c *Session) CreateVault(_ context.Context, v logs.ID) error {
	defer c.lock()()
	if _, ok := c.s.vaults[v]; ok {
		return sync.ErrConflict
	}
	c.s.vaults[v] = &vault{roles: map[logs.ID]string{c.account: RoleAdmin}, blobs: map[sync.BlobRef]blob{}}
	c.s.remember(c.account, v)
	c.s.write()
	return nil
}

// GetHeads implements sync.Transport.
func (c *Session) GetHeads(_ context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	defer c.lock()()
	if err := c.member(v, false); err != nil {
		return sync.HeadPage{}, err
	}
	out := sync.HeadPage{}
	vd, ok := c.s.vaults[v]
	if !ok {
		return out, nil
	}
	for _, r := range vd.heads {
		if r.seq >= from && c.visible(r.w) {
			out.Records = append(out.Records, bytes.Clone(r.bytes))
			out.End = logs.BindHead(logs.HeadRef{Seq: r.seq, Hash: r.hash})
		}
	}
	return out, nil
}

// PutHead implements sync.Transport.
func (c *Session) PutHead(_ context.Context, v logs.ID, h sync.HeadAppend) error {
	defer c.lock()()
	if err := c.member(v, true); err != nil {
		return err
	}
	if len(h.Record) > MaxHead {
		return sync.ErrTooLarge
	}
	vd := c.s.vaults[v]
	if err := next(vd.heads, h.Seq, h.Prev); err != nil {
		return err
	}
	if !fits(c.s.logs[logs.LogID{Kind: logs.KindVault, ID: v}], h) {
		return sync.ErrConflict
	}
	vd.heads = append(vd.heads, record{w: c.s.write(), author: c.account, seq: h.Seq, prev: h.Prev, hash: h.Hash, bytes: bytes.Clone(h.Record)})
	return nil
}

// GetBlobs implements sync.Transport.
func (c *Session) GetBlobs(_ context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	defer c.lock()()
	if err := c.member(v, false); err != nil {
		return nil, err
	}
	vd, ok := c.s.vaults[v]
	if !ok {
		return nil, nil
	}
	var out []sync.BlobData
	for _, r := range refs {
		b, ok := vd.blobs[r]
		if ok && c.visible(b.w) {
			out = append(out, sync.BlobData{Item: r.Item, Rev: r.Rev, Bytes: bytes.Clone(b.bytes)})
			c.record(v, "item", r.Item, r.Rev)
		}
	}
	return out, nil
}

// PutBlobs implements sync.Transport: all or none, as one request to the server.
func (c *Session) PutBlobs(_ context.Context, v logs.ID, blobs ...sync.BlobData) error {
	defer c.lock()()
	if err := c.member(v, true); err != nil {
		return err
	}
	vd := c.s.vaults[v]
	before := maps.Clone(vd.blobs)
	for _, b := range blobs {
		if err := c.putBlob(vd, b); err != nil {
			vd.blobs = before
			return err
		}
	}
	return nil
}

func (c *Session) putBlob(vd *vault, b sync.BlobData) error {
	if len(b.Bytes) > MaxBlob {
		return sync.ErrTooLarge
	}
	// Blobs are stored by content (04 SY-6): the hash is the server's own, race losers do not block a revision.
	ref := sync.BlobRef{Item: b.Item, Rev: b.Rev, Hash: crypto.Hash(b.Bytes)}
	if _, ok := vd.blobs[ref]; ok {
		return sync.ErrConflict
	}
	if b.Rev > 0 {
		if _, ok := vd.candidate(b.Item, b.Rev-1); !ok {
			return sync.ErrSequence
		}
	}
	vd.blobs[ref] = blob{w: c.s.write(), bytes: bytes.Clone(b.Bytes)}
	return nil
}

// candidate returns the oldest stored blob of an item revision, whatever its hash.
func (vd *vault) candidate(item logs.ID, rev uint64) (blob, bool) {
	var out blob
	found := false
	for ref, b := range vd.blobs {
		if ref.Item == item && ref.Rev == rev && (!found || b.w < out.w) {
			out, found = b, true
		}
	}
	return out, found
}

// PutEnvelope implements sync.Transport.
func (c *Session) PutEnvelope(_ context.Context, e sync.Envelope) (uint64, error) {
	defer c.lock()()
	if len(e.Payload) > MaxEnvelope || len(e.Recipient) > MaxRecipient {
		return 0, sync.ErrTooLarge
	}
	if len(e.Payload) == 0 || len(e.Recipient) == 0 {
		return 0, sync.ErrInvalid
	}
	a := c.s.acct(c.account)
	for _, x := range a.envelopes {
		if x.e.ID == e.ID {
			return 0, sync.ErrConflict
		}
	}
	e.Cursor = uint64(len(a.envelopes)) + 1
	e.Recipient, e.Payload = bytes.Clone(e.Recipient), bytes.Clone(e.Payload)
	a.envelopes = append(a.envelopes, envelope{w: c.s.write(), e: e})
	return e.Cursor, nil
}

// GetEnvelopes implements sync.Transport.
func (c *Session) GetEnvelopes(_ context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	defer c.lock()()
	var out []sync.Envelope
	for _, x := range c.s.acct(c.account).envelopes {
		if bytes.Equal(x.e.Recipient, recipient) && x.e.Cursor > after && c.visible(x.w) {
			out = append(out, clone(x.e))
			c.record(logs.ID{}, "account-envelope", x.e.ID, 0)
		}
	}
	return out, nil
}

func clone(e sync.Envelope) sync.Envelope {
	e.Recipient, e.Payload = bytes.Clone(e.Recipient), bytes.Clone(e.Payload)
	return e
}

// FetchRecovery implements sync.Transport (public; 10 fetches per account and hour).
func (c *Session) FetchRecovery(_ context.Context, handle string) (sync.RecoveryMaterial, error) {
	defer c.lock()()
	id, ok := c.s.handles[handle]
	if !ok {
		return sync.RecoveryMaterial{}, sync.ErrNotFound
	}
	a := c.s.acct(id)
	now := c.s.now()
	recent := a.recovery[:0]
	for _, t := range a.recovery {
		if t+RecoveryWindow > now {
			recent = append(recent, t)
		}
	}
	a.recovery = recent
	if len(recent) >= RecoveryLimit {
		return sync.RecoveryMaterial{}, sync.ErrRateLimited
	}
	a.recovery = append(a.recovery, now)
	m := sync.RecoveryMaterial{Account: id}
	for _, r := range c.s.logs[logs.LogID{Kind: logs.KindAccount, ID: id}] {
		m.Entries = append(m.Entries, bytes.Clone(r.bytes))
	}
	newest := map[string]sync.Envelope{}
	var order []string
	for _, x := range a.envelopes {
		if len(x.e.Recipient) != crypto.KidSize {
			continue
		}
		k := string(x.e.Recipient)
		if _, seen := newest[k]; !seen {
			order = append(order, k)
		}
		newest[k] = x.e
	}
	for _, k := range order {
		m.Envelopes = append(m.Envelopes, clone(newest[k]))
	}
	return m, nil
}

// Rendezvous kinds.
const (
	kindPairing = "pairing"
	kindConfirm = "confirm"
)

func (c *Session) create(kind string, id, account logs.ID, request []byte) ([]byte, error) {
	if len(request) > MaxRequest {
		return nil, sync.ErrTooLarge
	}
	if _, ok := c.s.rdv[id]; ok {
		return nil, sync.ErrConflict
	}
	now := c.s.now()
	if kind == kindPairing {
		w, ok := c.s.windows[account]
		if !ok || w.expires <= now {
			return nil, sync.ErrForbidden // no pairing window (05 PR-11)
		}
		open := 0
		for _, r := range c.s.rdv {
			if r.kind == kindPairing && r.account == account && r.expires > now && r.window == w.id {
				open++
			}
		}
		if open >= MaxOpenPairing {
			return nil, sync.ErrRateLimited
		}
	}
	poll := make([]byte, 32)
	_, _ = rand.Read(poll)
	c.s.rdv[id] = &rendezvous{kind: kind, account: account, request: bytes.Clone(request),
		poll: crypto.Hash(crypto.Label("poll-token"), poll), window: c.s.windows[account].id, expires: now + RendezvousTTL}
	c.s.write()
	return poll, nil
}

// open returns an open (not completed, not expired) rendezvous of the caller's account.
func (c *Session) open(kind string, id logs.ID) (*rendezvous, error) {
	r, ok := c.s.rdv[id]
	if !ok || r.kind != kind || r.account != c.account || r.done || r.expires <= c.s.now() {
		return nil, sync.ErrNotFound
	}
	return r, nil
}

func (c *Session) complete(kind string, id logs.ID, response []byte) error {
	if len(response) > MaxResponse {
		return sync.ErrTooLarge
	}
	r, err := c.open(kind, id)
	if err != nil {
		return err
	}
	r.response, r.done = bytes.Clone(response), true
	if kind == kindPairing {
		delete(c.s.windows, r.account)
	}
	c.s.write()
	return nil
}

func (c *Session) take(kind string, id logs.ID, poll []byte) (bool, []byte, error) {
	r, ok := c.s.rdv[id]
	if !ok || r.kind != kind || r.expires <= c.s.now() || crypto.Hash(crypto.Label("poll-token"), poll) != r.poll {
		return false, nil, sync.ErrNotFound
	}
	if !r.done {
		return false, nil, nil
	}
	delete(c.s.rdv, id)
	c.s.write()
	return true, bytes.Clone(r.response), nil
}

// OpenPairingWindow implements sync.Transport: it opens or renews the own account's pairing window for
// RendezvousTTL (05 PR-11); a completed pairing closes it.
func (c *Session) OpenPairingWindow(_ context.Context) error {
	defer c.lock()()
	c.s.opened++
	c.s.windows[c.account] = pairingWindow{id: c.s.opened, expires: c.s.now() + RendezvousTTL}
	c.s.write()
	return nil
}

// CreatePairing implements sync.Transport (public; only while the account's pairing window is open, PR-11).
func (c *Session) CreatePairing(_ context.Context, pid, account logs.ID, request []byte) ([]byte, error) {
	defer c.lock()()
	return c.create(kindPairing, pid, account, request)
}

// GetPairingRequest implements sync.Transport.
func (c *Session) GetPairingRequest(_ context.Context, pid logs.ID) ([]byte, error) {
	defer c.lock()()
	r, err := c.open(kindPairing, pid)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(r.request), nil
}

// CompletePairing implements sync.Transport.
func (c *Session) CompletePairing(_ context.Context, pid logs.ID, response []byte) error {
	defer c.lock()()
	return c.complete(kindPairing, pid, response)
}

// TakePairingResponse implements sync.Transport (public, poll token).
func (c *Session) TakePairingResponse(_ context.Context, pid logs.ID, poll []byte) (bool, []byte, error) {
	defer c.lock()()
	return c.take(kindPairing, pid, poll)
}

// CreateConfirmation implements sync.Transport.
func (c *Session) CreateConfirmation(_ context.Context, cid logs.ID, request []byte) ([]byte, error) {
	defer c.lock()()
	return c.create(kindConfirm, cid, c.account, request)
}

// GetConfirmationRequest implements sync.Transport.
func (c *Session) GetConfirmationRequest(_ context.Context, cid logs.ID) ([]byte, error) {
	defer c.lock()()
	r, err := c.open(kindConfirm, cid)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(r.request), nil
}

// CompleteConfirmation implements sync.Transport.
func (c *Session) CompleteConfirmation(_ context.Context, cid logs.ID, response []byte) error {
	defer c.lock()()
	return c.complete(kindConfirm, cid, response)
}

// TakeConfirmationResponse implements sync.Transport.
func (c *Session) TakeConfirmationResponse(_ context.Context, cid logs.ID, poll []byte) (bool, []byte, error) {
	defer c.lock()()
	return c.take(kindConfirm, cid, poll)
}

// PutGossip implements sync.Transport.
func (c *Session) PutGossip(_ context.Context, rec []byte) error {
	defer c.lock()()
	if len(rec) > MaxGossip {
		return sync.ErrTooLarge
	}
	a := c.s.acct(c.account)
	a.gossip = append(a.gossip, blob{w: c.s.write(), bytes: bytes.Clone(rec)})
	return nil
}

// GetGossip implements sync.Transport.
func (c *Session) GetGossip(_ context.Context) ([][]byte, error) {
	defer c.lock()()
	var out [][]byte
	for _, g := range c.s.acct(c.account).gossip {
		if c.visible(g.w) {
			out = append(out, bytes.Clone(g.bytes))
		}
	}
	return out, nil
}

// Blob returns a stored item revision (for mutations that move revisions): the one with ref.Hash, or the oldest
// of the revision number when ref.Hash is zero.
func (s *Server) Blob(v logs.ID, ref sync.BlobRef) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vd, ok := s.vaults[v]
	if !ok {
		return nil, false
	}
	b, ok := vd.blobs[ref]
	if ref.Hash == (sync.Hash{}) {
		b, ok = vd.candidate(ref.Item, ref.Rev)
	}
	return bytes.Clone(b.bytes), ok
}

// Log returns the stored entries of a log (for building forged branches and assertions).
func (s *Server) Log(id logs.LogID) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out [][]byte
	for _, r := range s.logs[id] {
		out = append(out, bytes.Clone(r.bytes))
	}
	return out
}

// Role returns an account's role in the access mirror of a vault ("" without one), without a permission check.
func (s *Server) Role(v, account logs.ID) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if vd, ok := s.vaults[v]; ok {
		return vd.roles[account]
	}
	return ""
}

// Heads returns the stored head records of a vault.
func (s *Server) Heads(v logs.ID) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out [][]byte
	if vd, ok := s.vaults[v]; ok {
		for _, r := range vd.heads {
			out = append(out, bytes.Clone(r.bytes))
		}
	}
	return out
}

// Clone returns an independent copy of the store (a branch for fork scenarios) with the same clock.
func (s *Server) Clone() *Server { return s.CloneWithClock(s.now) }

// CloneWithClock is Clone with another clock: a copy that runs on its own time (a test world copied before each
// of several independent runs).
func (s *Server) CloneWithClock(now func() uint64) *Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := New(now)
	c.writes = s.writes
	for id, list := range s.logs {
		c.logs[id] = append([]record(nil), list...)
	}
	for id, v := range s.vaults {
		nv := &vault{roles: map[logs.ID]string{}, heads: append([]record(nil), v.heads...), blobs: map[sync.BlobRef]blob{},
			envelopes: append([]shareEnvelope(nil), v.envelopes...), former: maps.Clone(v.former),
			positions: maps.Clone(v.positions)}
		for k, r := range v.roles {
			nv.roles[k] = r
		}
		for k, b := range v.blobs {
			nv.blobs[k] = b
		}
		if v.attachments != nil {
			nv.attachments = map[logs.ID]*attachment{}
		}
		for k, a := range v.attachments {
			cp := *a
			cp.chunks = append([][]byte(nil), a.chunks...) // chunks themselves are never changed
			nv.attachments[k] = &cp
		}
		c.vaults[id] = nv
	}
	for id, a := range s.accts {
		c.accts[id] = &acct{envelopes: append([]envelope(nil), a.envelopes...), gossip: append([]blob(nil), a.gossip...),
			recovery: append([]uint64(nil), a.recovery...)}
	}
	for h, id := range s.handles {
		c.handles[h] = id
	}
	for id, r := range s.rdv {
		cp := *r
		c.rdv[id] = &cp
	}
	for id, o := range s.orgs {
		no := &org{roles: map[logs.ID]string{}, invites: append([]invite(nil), o.invites...)}
		for k, r := range o.roles {
			no.roles[k] = r
		}
		for _, p := range o.proposals {
			cp := *p
			cp.approvals = maps.Clone(p.approvals) // replaced in place by PutOrgApproval; the payloads never change
			no.proposals = append(no.proposals, &cp)
		}
		c.orgs[id] = no
	}
	c.cursor = s.cursor
	c.pushOrigins = slices.Clone(s.pushOrigins)
	maps.Copy(c.push, s.push)
	for id, l := range s.links {
		cp := *l
		cp.views = append([]uint64(nil), l.views...)
		c.links[id] = &cp
	}
	for m, a := range s.owners {
		c.owners[m] = a
	}
	s.cloneAgents(c)
	c.reqLinks = cloneRequests(s.reqLinks)
	c.noMail, c.mails, c.mailJobs = s.noMail, slices.Clone(s.mails), slices.Clone(s.mailJobs)
	c.access = append([]AccessRecord(nil), s.access...)
	for id, d := range s.deleted {
		c.deleted[id] = d
	}
	for id, p := range s.past {
		c.past[id] = maps.Clone(p)
	}
	for id, f := range s.former {
		c.former[id] = maps.Clone(f)
	}
	c.quota = s.quota
	c.tree, c.records, c.tlogOrigin, c.cosigners = slices.Clone(s.tree), slices.Clone(s.records), s.tlogOrigin, slices.Clone(s.cosigners)
	c.idp = s.idp.clone()
	for k, st := range s.emSetups {
		cp := *st
		cp.shares = append([]sync.EmergencyShareUpload(nil), st.shares...)
		c.emSetups[k] = &cp
	}
	for id, r := range s.emRequests {
		cp := *r
		cp.releases = append([]sync.EmergencyRelease(nil), r.releases...)
		c.emRequests[id] = &cp
	}
	for _, r := range s.requests {
		cp := *r
		c.requests = append(c.requests, &cp) // the stored bytes are never changed
	}
	return c
}
