package sync

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
)

// stateVersion is the format version of ClientState (spec/README.md: top-level stored formats carry v: 1).
const stateVersion = 1

// Values of ClientState.Joined and ClientState.Status (07 §2, §4).
const (
	JoinedGenesis     = "genesis"
	JoinedPairing     = "pairing"
	JoinedPasskey     = "passkey"
	JoinedSecurityKey = "security-key"
	JoinedRecovery    = "recovery"
	JoinedMachine     = "machine" // the engine of a machine (05 §10, 07 MS-5)
	StatusConfirmed   = "confirmed"
	StatusUnconfirmed = "unconfirmed"
	PinSeen           = "seen" // learned while validating signatures; kept for key-change detection only
	PinTOFU           = "tofu"
	PinVerified       = "verified"
)

// ClientState is the persistent client state of one holder (spec 07 §2, extended for OI-24 by the per-vault seen
// ik_kids and per-author positions in HeadState, for OI-45 by the follow-ups of interrupted operations, and for
// OI-40 by the copy of the own account log's acknowledged entries, AccountLog, 07 CS-13, and for OI-140 by the
// removed authorities still to revoke at the server, Revocations, 05 RV-5, for AP 3.10 by the first sights of
// break-glass requests, BreakGlass, 15 BG-4, for OI-16 by the copies of org and vault logs, Copies, 07 CS-16, and
// for AP 4.2 by the transparency view, Tlog, 20 §5, for AP 4.4 by the IdP logins, IdP, 24 IP-17, and for OI-240
// by the agent requests this holder decided, Agents, 07 CS-20).
type ClientState struct {
	V           uint64           `cbor:"v"`
	Holder      ID               `cbor:"holder"`
	Account     logs.AccountRef  `cbor:"account"`
	Server      string           `cbor:"server"`
	RPID        string           `cbor:"rp_id,omitempty"` // the account's pinned RP ID, absent for rpid.Default (07 RI-2)
	Joined      string           `cbor:"joined"`
	Status      string           `cbor:"status"`
	MinVersion  uint64           `cbor:"min_version"`
	AKEpoch     uint64           `cbor:"ak_epoch"`
	Logs        Logs             `cbor:"logs"`
	Heads       []HeadState      `cbor:"heads"`
	Peers       []Pin            `cbor:"peers"`
	Orgs        []OrgPin         `cbor:"orgs"`
	Machines    []MachinePin     `cbor:"machines"`
	Gossip      []GossipSeen     `cbor:"gossip"`
	Switches    []Switch         `cbor:"switches,omitempty"`
	Outbox      []Followup       `cbor:"outbox,omitempty"`
	Written     []HeadRef        `cbor:"written,omitempty"` // own heads not accepted yet (07 CS-13b)
	Revocations []ID             `cbor:"revocations,omitempty"`
	AccountLog  [][]byte         `cbor:"account_log,omitempty"`
	Copies      []LogCopy        `cbor:"copies,omitempty"`
	Emergency   []EmergencySeen  `cbor:"emergency,omitempty"`
	BreakGlass  []BreakGlassSeen `cbor:"breakglass,omitempty"`
	Tlog        *TlogState       `cbor:"tlog,omitempty"`
	IdP         []IdPLogin       `cbor:"idp,omitempty"`
	Agents      []AgentDecided   `cbor:"agents,omitempty"`
	Kept        *Kept            `cbor:"kept,omitempty"`
	Counter     uint64           `cbor:"counter"`
}

// Kept holds the positions of a kept branch that PrepareResolution validated before this device writes a resolution
// of an account-log fork whose abandoned branch it stands on (05 §5, 07 CS-13a, OI-271): the device's entry at the
// fork point, the position of every org and vault log that validated against the kept branch, and the last served
// head of each such vault. The switch of exactly that abandoned entry consumes it (PublishResolution,
// RecoverResolution): they become the device's pre-rotation positions (03 AN-2).
type Kept struct {
	Abandoned LogRef    `cbor:"abandoned"`
	Orgs      []LogHWM  `cbor:"orgs"`
	Vaults    []LogHWM  `cbor:"vaults"`
	Heads     []HeadRef `cbor:"heads"`
}

// Switch records a fork resolution the user accepted on this holder: the own entry at the fork point that it
// abandoned, the resolve-fork entry of the accepted branch, when, and the org or vault log (nil for the own account
// log: FR-5, Engine.AcceptResolution, or the device's own resolution, PublishResolution; else FR-8,
// Engine.AcceptLogResolution). Switches are kept in the order they were accepted.
type Switch struct {
	Abandoned LogRef      `cbor:"abandoned"`
	Resolve   LogRef      `cbor:"resolve"`
	At        uint64      `cbor:"at"`
	Log       *logs.LogID `cbor:"log,omitempty"`
	// Heads are the last heads of the kept branch's vaults that this device fetched before it wrote the resolution
	// (Kept, 07 CS-13a): a head chain up to one is accepted against the account log before the resolution.
	Heads []HeadRef `cbor:"heads,omitempty"`
}

// Logs are the high-water marks of the own account log and of org and vault logs (FR-1). A zero LogRef (zero hash)
// means "nothing validated yet".
type Logs struct {
	Account LogRef   `cbor:"account"`
	Orgs    []LogHWM `cbor:"orgs"`
	Vaults  []LogHWM `cbor:"vaults"`
}

// LogHWM is the high-water mark of one org or vault log.
type LogHWM struct {
	ID  ID     `cbor:"id"`
	HWM LogRef `cbor:"hwm"`
}

// HeadRef names the last accepted head of a vault (07 §2 heads, handover and gossip).
type HeadRef struct {
	Vault ID     `cbor:"vault"`
	Seq   uint64 `cbor:"seq"`
	Hash  Hash   `cbor:"hash"`
}

// HeadState is the persisted head state of one vault: the 07 §2 head reference, the accepted head itself, its
// triples (HD-7), every ik_kid seen in the vault (IT-5) as one byte string of sorted 16-byte ids, and the highest
// account-log position per author (HD-6). The last two are the OI-24 extension.
type HeadState struct {
	Vault   ID                `cbor:"vault"`
	Seq     uint64            `cbor:"seq"`
	Hash    Hash              `cbor:"hash"`
	Head    items.Head        `cbor:"head"`
	Items   []items.Triple    `cbor:"items"`
	IKKids  []byte            `cbor:"ik_kids"`
	Authors []items.AuthorSeq `cbor:"authors"`
}

// Pin is a pinned account of another user (07 §2, PN-1): state "seen" (learned while validating signatures, kept
// only to detect key changes), "tofu" (accepted by the user without comparison) or "verified" (safety number
// compared), the time it was pinned, the time of verification, and the highest validated position of its log.
type Pin struct {
	Account  logs.AccountRef `cbor:"account"`
	State    string          `cbor:"state"`
	Since    uint64          `cbor:"since"`
	Verified *uint64         `cbor:"verified,omitempty"`
	Seen     LogRef          `cbor:"seen"`
}

// OrgPin is a pinned organisation (07 §2).
type OrgPin struct {
	Org   logs.OrgRef `cbor:"org"`
	State string      `cbor:"state"`
	Since uint64      `cbor:"since"`
}

// MachinePin is a machine fingerprint this user compared (07 §2, MK-2).
type MachinePin struct {
	Machine  ID         `cbor:"machine"`
	Kid      crypto.Kid `cbor:"kid"`
	Verified uint64     `cbor:"verified"`
}

// GossipSeen records the newest gossip counter seen from a device authority and when (07 §7). The entry for the
// holder itself records its own last upload.
type GossipSeen struct {
	Authority ID     `cbor:"authority"`
	Counter   uint64 `cbor:"counter"`
	Seen      uint64 `cbor:"seen"`
}

// Handover is the state a device hands to a new or confirmed device inside the pairing or confirmation envelope
// (07 §5).
type Handover struct {
	Logs       Logs          `cbor:"logs"`
	Heads      []HeadRef     `cbor:"heads"`
	Peers      []Pin         `cbor:"peers"`
	Orgs       []OrgPin      `cbor:"orgs"`
	Machines   []MachinePin  `cbor:"machines"`
	MinVersion uint64        `cbor:"min_version"`
	Tlog       *HandoverTlog `cbor:"tlog,omitempty"`  // 20 TL-6a
	RPID       string        `cbor:"rp_id,omitempty"` // the account's pinned RP ID, absent for rpid.Default (HO-5)
}

// Encode returns the canonical encoding of the state.
func (s *ClientState) Encode() []byte { return must(cbor.Marshal(s)) }

// DecodeState decodes a client state strictly: canonical CBOR without unknown keys, v = 1, known joined and status
// values, a pinned RP ID in its stored form (pinnedRPID), every list sorted by its first field without duplicates, every head state consistent (HeadState.Restore)
// an account-log copy of at most MaxAccountCopy bytes (its entries are checked by AccountCopy) and valid copies of
// org and vault logs (checkCopies, 07 CS-16). Failures are ErrState.
func DecodeState(b []byte) (*ClientState, error) {
	var s ClientState
	if err := cbor.Unmarshal(b, &s); err != nil {
		return nil, ErrState
	}
	if s.V != stateVersion {
		return nil, ErrState
	}
	if !oneOf(s.Joined, JoinedGenesis, JoinedPairing, JoinedPasskey, JoinedSecurityKey, JoinedRecovery, JoinedMachine) {
		return nil, ErrState
	}
	if !oneOf(s.Status, StatusConfirmed, StatusUnconfirmed) {
		return nil, ErrState
	}
	if !pinnedRPID(s.RPID) {
		return nil, ErrState
	}
	if err := checkShared(&s.Logs, s.Peers, s.Orgs, s.Machines); err != nil {
		return nil, err
	}
	if !ascending(s.Heads, func(h HeadState) []byte { return h.Vault[:] }) {
		return nil, ErrState
	}
	if !ascending(s.Gossip, func(g GossipSeen) []byte { return g.Authority[:] }) {
		return nil, ErrState
	}
	if !ascending(s.Emergency, emergencyKey) {
		return nil, ErrState
	}
	if !ascending(s.BreakGlass, breakGlassKey) {
		return nil, ErrState
	}
	if !ascending(s.IdP, idpKey) {
		return nil, ErrState
	}
	if !ascending(s.Agents, agentDecidedKey) {
		return nil, ErrState
	}
	if len(s.Agents) > MaxAgentDecided {
		return nil, ErrState
	}
	if !ascending(s.Revocations, idKey) {
		return nil, ErrState
	}
	for i := range s.Heads {
		if _, err := s.Heads[i].Restore(); err != nil {
			return nil, err
		}
	}
	if err := checkOutbox(s.Outbox); err != nil {
		return nil, err
	}
	if !ascending(s.Written, writtenKey) {
		return nil, ErrState
	}
	if !copySize(s.AccountLog) {
		return nil, ErrState
	}
	if err := checkCopies(&s); err != nil {
		return nil, err
	}
	if s.Tlog != nil {
		s.Tlog = s.Tlog.upgrade()
		if err := s.Tlog.check(); err != nil {
			return nil, err
		}
	}
	if err := checkKept(&s); err != nil {
		return nil, err
	}
	return &s, nil
}

// checkKept validates the kept positions and the head marks of the switches (07 CS-13a): sorted by id (heads by
// vault) without duplicates.
func checkKept(s *ClientState) error {
	for _, sw := range s.Switches {
		if !ascending(sw.Heads, headRefKey) {
			return ErrState
		}
	}
	if s.Kept == nil {
		return nil
	}
	if !ascending(s.Kept.Orgs, hwmKey) {
		return ErrState
	}
	if !ascending(s.Kept.Vaults, hwmKey) {
		return ErrState
	}
	if !ascending(s.Kept.Heads, headRefKey) {
		return ErrState
	}
	return nil
}

func headRefKey(h HeadRef) []byte { return h.Vault[:] }

// checkShared validates the parts that ClientState and Handover share.
func checkShared(l *Logs, peers []Pin, orgs []OrgPin, machines []MachinePin) error {
	if !ascending(l.Orgs, hwmKey) {
		return ErrState
	}
	if !ascending(l.Vaults, hwmKey) {
		return ErrState
	}
	if !ascending(peers, func(p Pin) []byte { return p.Account.Account[:] }) {
		return ErrState
	}
	if !ascending(orgs, func(o OrgPin) []byte { return o.Org.Org[:] }) {
		return ErrState
	}
	if !ascending(machines, func(m MachinePin) []byte { return m.Machine[:] }) {
		return ErrState
	}
	for _, p := range peers {
		if !oneOf(p.State, PinSeen, PinTOFU, PinVerified) {
			return ErrState
		}
	}
	for _, o := range orgs {
		if !oneOf(o.State, PinTOFU, PinVerified) {
			return ErrState
		}
	}
	return nil
}

func hwmKey(h LogHWM) []byte { return h.ID[:] }

// pinnedRPID reports whether id is the stored form of a pinned RP ID (07 RI-2): absent ("") for rpid.Default, else
// a valid RP ID other than the default, so that every RP ID has exactly one encoding.
func pinnedRPID(id string) bool {
	if id == "" {
		return true
	}
	if id == rpid.Default {
		return false
	}
	return rpid.Check(id) == nil
}

// storedRPID returns the stored form of an RP ID: "" for rpid.Default.
func storedRPID(id string) string {
	if id == rpid.Default {
		return ""
	}
	return id
}

// ascending reports whether the keys of list are strictly ascending (sorted, no duplicates).
func ascending[T any](list []T, key func(T) []byte) bool {
	for i := 1; i < len(list); i++ {
		if bytes.Compare(key(list[i-1]), key(list[i])) >= 0 {
			return false
		}
	}
	return true
}

// oneOf reports whether v is one of the allowed values.
func oneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// Restore checks the head state and rebuilds the vault's accepted state (items.RestoreVaultState): vault, seq and
// hash must match the head, ik_kids must be a strictly ascending list of 16-byte ids. Failures are ErrState.
func (h *HeadState) Restore() (*items.VaultState, error) {
	if h.Vault != ID(h.Head.Vault) {
		return nil, ErrState
	}
	if h.Seq != h.Head.Seq {
		return nil, ErrState
	}
	if h.Hash != Hash(h.Head.Hash()) {
		return nil, ErrState
	}
	kids, err := splitIDs(h.IKKids)
	if err != nil {
		return nil, err
	}
	st, err := items.RestoreVaultState(items.Snapshot{Head: h.Head, Triples: h.Items, IKKids: kids, Authors: h.Authors})
	if err != nil {
		return nil, ErrState
	}
	return st, nil
}

// splitIDs splits a byte string of strictly ascending 16-byte ids.
func splitIDs(b []byte) ([]items.ID, error) {
	if len(b)%items.IDSize != 0 {
		return nil, ErrState
	}
	out := make([]items.ID, 0, len(b)/items.IDSize)
	for i := 0; i < len(b); i += items.IDSize {
		out = append(out, items.ID(b[i:i+items.IDSize]))
	}
	if !ascending(out, func(id items.ID) []byte { return id[:] }) {
		return nil, ErrState
	}
	return out, nil
}

// headState builds the persisted form of an accepted vault state.
func headState(snap items.Snapshot) HeadState {
	kids := make([]byte, 0, len(snap.IKKids)*items.IDSize)
	for _, k := range snap.IKKids {
		kids = append(kids, k[:]...)
	}
	return HeadState{Vault: ID(snap.Head.Vault), Seq: snap.Head.Seq, Hash: Hash(snap.Head.Hash()), Head: snap.Head,
		Items: snap.Triples, IKKids: kids, Authors: snap.Authors}
}

// Encode returns the canonical encoding of the handover.
func (h *Handover) Encode() []byte { return must(cbor.Marshal(h)) }

// DecodeHandover decodes a handover strictly (at most account.MaxHandover bytes, canonical CBOR, sorted lists,
// known pin states, an RP ID in its stored form). Failures are ErrMalformed.
func DecodeHandover(b []byte) (*Handover, error) {
	if len(b) > account.MaxHandover {
		return nil, ErrMalformed
	}
	var h Handover
	if err := cbor.Unmarshal(b, &h); err != nil {
		return nil, ErrMalformed
	}
	if err := checkShared(&h.Logs, h.Peers, h.Orgs, h.Machines); err != nil {
		return nil, ErrMalformed
	}
	if !pinnedRPID(h.RPID) {
		return nil, ErrMalformed
	}
	if !ascending(h.Heads, func(r HeadRef) []byte { return r.Vault[:] }) {
		return nil, ErrMalformed
	}
	if h.Tlog != nil {
		if err := h.Tlog.check(); err != nil {
			return nil, err
		}
	}
	return &h, nil
}

// must unwraps results that can only fail on programming errors (encoding fixed-shape structures). Untrusted input
// never reaches such a call.
func must[T any](v T, err error) T {
	if err != nil {
		panic("sync: internal invariant violated")
	}
	return v
}
