package logs

import (
	"bytes"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Account-log entry types (03 §4.2).
const (
	TypeGenesis          = "genesis"
	TypeAddAuthority     = "add-authority"
	TypeRemoveAuthority  = "remove-authority"
	TypeRotate           = "rotate"
	TypeSetMinVersion    = "set-min-version"
	TypeAddCredential    = "add-credential"    //nolint:gosec // G101: an entry type name, not a credential
	TypeRemoveCredential = "remove-credential" //nolint:gosec // G101: an entry type name, not a credential
	TypeResolveFork      = "resolve-fork"
)

// Rotation reasons (03 §4.2).
const (
	ReasonRemoval   = "removal"
	ReasonRecovery  = "recovery"
	ReasonFork      = "fork"
	ReasonScheduled = "scheduled"
)

// Account-log limits.
const (
	// MaxActiveAuthorities is the largest number of active authorities (AL-2).
	MaxActiveAuthorities = 64
	// MaxCredentialID bounds WebAuthn credential ids (02 §3).
	MaxCredentialID = 1023
	// MaxNameCiphertext bounds encrypted authority and credential names.
	MaxNameCiphertext = 1024
	// MaxRecoveryIndex is the largest position of a code in a recovery-code set (02 §3, RC-K1).
	MaxRecoveryIndex = 7
	// MinEmergencyThreshold is the smallest number of trustees that can activate emergency access (AL-13, 12 EA-2).
	MinEmergencyThreshold = 2
	// MaxTrustees is the largest number of trustees of an emergency authority (AL-13).
	MaxTrustees = 16
	// MinEmergencyWait and MaxEmergencyWait bound the waiting period in seconds (3 and 90 days, AL-13).
	MinEmergencyWait = 3 * 24 * 3600
	MaxEmergencyWait = 90 * 24 * 3600
)

// AuthorityKind is the kind of an authority (02 §3).
type AuthorityKind string

// Authority kinds.
const (
	AuthorityDevice   AuthorityKind = "device"
	AuthorityPasskey  AuthorityKind = "passkey"
	AuthorityRecovery AuthorityKind = "recovery"
	// AuthorityEmergency is the authority of the Shamir-split emergency secret (phase 3, spec 12).
	AuthorityEmergency AuthorityKind = "emergency"
)

// EmergencyParams are the parameters of an emergency authority (12 §2): the threshold k, the waiting period in
// seconds and the trustees, strictly ascending by account id. Trustee i holds the share with index i + 1.
type EmergencyParams struct {
	Threshold uint64       `cbor:"threshold"`
	Wait      uint64       `cbor:"wait"`
	Trustees  []AccountRef `cbor:"trustees"`
}

// Index returns the share index (1…n) of a trustee, or false if the account is not a trustee with that genesis.
func (p *EmergencyParams) Index(t AccountRef) (uint64, bool) {
	for i, x := range p.Trustees {
		if x == t {
			return uint64(i) + 1, true //nolint:gosec // G115: i < MaxTrustees
		}
	}
	return 0, false
}

// Device storage classes (DV-2).
const (
	StorageHardware = "hardware"
	StorageSoftware = "software"
)

// AuthorityRecord is the record of an authority in the account log (02 §3).
type AuthorityRecord struct {
	ID           ID               `cbor:"id"`
	Kind         AuthorityKind    `cbor:"kind"`
	Bundle       Key              `cbor:"bundle"`
	Name         []byte           `cbor:"name"`
	Bind         *Hash            `cbor:"bind,omitempty"`
	CredentialID []byte           `cbor:"credential_id,omitempty"`
	Synced       *bool            `cbor:"synced,omitempty"`
	Storage      string           `cbor:"storage,omitempty"`
	Set          *ID              `cbor:"set,omitempty"`
	Index        *uint64          `cbor:"index,omitempty"`
	Emergency    *EmergencyParams `cbor:"emergency,omitempty"`
}

// GenesisBody is the body of the account-log genesis.
type GenesisBody struct {
	Account       ID              `cbor:"account"`
	Identity      Key             `cbor:"identity"`
	Authority     AuthorityRecord `cbor:"authority"`
	AKCommit      Hash            `cbor:"ak_commit"`
	PersonalVault ID              `cbor:"personal_vault"`
	MinVersion    uint64          `cbor:"min_version"`
}

// AddAuthorityBody is the body of add-authority.
type AddAuthorityBody struct {
	Authority AuthorityRecord `cbor:"authority"`
}

// RemoveAuthorityBody is the body of remove-authority.
type RemoveAuthorityBody struct {
	Authority ID `cbor:"authority"`
}

// RotateBody is the body of an account-log rotate.
type RotateBody struct {
	Epoch         uint64 `cbor:"epoch"`
	AKCommit      Hash   `cbor:"ak_commit"`
	AKPrev        Hash   `cbor:"ak_prev"`
	Identity      Key    `cbor:"identity"`
	IdentityWrap  Hash   `cbor:"identity_wrap"`
	PersonalEpoch uint64 `cbor:"personal_epoch"`
	Reason        string `cbor:"reason"`
}

// SetMinVersionBody is the body of set-min-version.
type SetMinVersionBody struct {
	MinVersion uint64 `cbor:"min_version"`
}

// AddCredentialBody is the body of add-credential (login-only passkeys, 02 §3.5).
type AddCredentialBody struct {
	CredentialID []byte `cbor:"credential_id"`
	Name         []byte `cbor:"name"`
}

// RemoveCredentialBody is the body of remove-credential.
type RemoveCredentialBody struct {
	CredentialID []byte `cbor:"credential_id"`
}

// ResolveForkBody is the body of resolve-fork.
type ResolveForkBody struct {
	Abandoned LogRef `cbor:"abandoned"`
}

// Authority is an authority of the account with its lifetime in the log.
type Authority struct {
	AuthorityRecord
	Added      uint64 // seq of the entry that added it (0 for the genesis authority)
	AddedEntry Hash   // hash of that entry
	AddedBy    ID     // authority that signed that entry (its own id for the genesis authority)
	Removed    bool
	RemovedAt  uint64 // seq of the remove-authority entry
}

// Kid returns the authority's key identifier.
func (a *Authority) Kid() crypto.Kid { return a.Bundle.B.Kid() }

// ActiveAt reports whether the authority was active in the state after entry s.
func (a *Authority) ActiveAt(s uint64) bool {
	if a.Added > s {
		return false
	}
	if !a.Removed {
		return true
	}
	return a.RemovedAt > s
}

// Epoch is an account epoch: its identity, AK commitment and the entry that started it.
type Epoch struct {
	Epoch    uint64
	Identity *crypto.Bundle
	Since    uint64 // seq of the genesis or rotate entry
	Entry    Hash   // hash of that entry
	AKCommit Hash   // ak_commit of the epoch
	AKPrev   Hash   // ak_prev of the rotate (H of Wrap(AK_e, "ak-prev", …), AK-4); zero for epoch 0
	Signer   ID     // device authority that signed the genesis or rotate entry
	Reason   string // rotate reason; empty for epoch 0
}

// Credential is a login-only credential (02 §3.5).
type Credential struct {
	ID    []byte
	Name  []byte
	Added uint64
}

// IdentityInfo describes the identity in force at an account-log position (SR-2, AN-1).
type IdentityInfo struct {
	Epoch      uint64
	Bundle     *crypto.Bundle
	Superseded bool   // a later rotate exists in the validated copy
	ByRotateAt uint64 // seq of that rotate (valid if Superseded)
}

// AccountLog is a client's validated copy of an account log and the state derived from it (03 §4.1).
type AccountLog struct {
	chain
	genesisKid    crypto.Kid
	epochs        []Epoch
	auth          map[ID]*Authority
	order         []ID
	activeKid     map[crypto.Kid]ID
	everKids      map[crypto.Kid]bool
	creds         map[string]*Credential
	minVersion    uint64
	personalVault ID
	personalEpoch uint64
	pending       bool
}

// NewAccountLog returns an empty copy of the account log of the given account.
func NewAccountLog(account ID) *AccountLog {
	return &AccountLog{
		chain:     newChain(LogID{Kind: KindAccount, ID: account}),
		auth:      map[ID]*Authority{},
		activeKid: map[crypto.Kid]ID{},
		everKids:  map[crypto.Kid]bool{},
		creds:     map[string]*Credential{},
	}
}

// ReplayAccount validates entries from genesis. On failure it returns the copy with the valid prefix and the error.
func ReplayAccount(account ID, entries []*Entry) (*AccountLog, error) {
	l := NewAccountLog(account)
	return l, l.appendAll(entries)
}

// Account returns the account id.
func (l *AccountLog) Account() ID { return l.id.ID }

// GenesisKid returns the kid of the genesis identity.
func (l *AccountLog) GenesisKid() crypto.Kid { return l.genesisKid }

// GenesisHash returns the entry hash of the genesis (the zero hash for an empty log). Authority binding tags cover
// it (AB-1, formal finding F2).
func (l *AccountLog) GenesisHash() Hash {
	var h Hash
	if l.Len() > 0 {
		h = l.hashes[0]
	}
	return h
}

// Ref returns the AccountRef of the account.
func (l *AccountLog) Ref() AccountRef { return AccountRef{Account: l.id.ID, Genesis: l.genesisKid} }

// Epoch returns the current account epoch.
func (l *AccountLog) Epoch() Epoch { return l.epochs[len(l.epochs)-1] }

// Epochs returns all epochs, oldest first.
func (l *AccountLog) Epochs() []Epoch { return slices.Clone(l.epochs) }

// PendingRotation reports whether a rotation is pending (AL-4, AL-5, AL-9).
func (l *AccountLog) PendingRotation() bool { return l.pending }

// MinVersion returns the account's minimum format version.
func (l *AccountLog) MinVersion() uint64 { return l.minVersion }

// PersonalVault returns the personal vault id and its current epoch per the account log.
func (l *AccountLog) PersonalVault() (ID, uint64) { return l.personalVault, l.personalEpoch }

// Authority returns the record of an authority (active or removed).
func (l *AccountLog) Authority(id ID) (*Authority, bool) {
	a, ok := l.auth[id]
	return a, ok
}

// Authorities returns all authorities in the order they were added.
func (l *AccountLog) Authorities() []*Authority {
	out := make([]*Authority, 0, len(l.order))
	for _, id := range l.order {
		out = append(out, l.auth[id])
	}
	return out
}

// ActiveByKid returns the active authority with the given kid.
func (l *AccountLog) ActiveByKid(k crypto.Kid) (*Authority, bool) {
	id, ok := l.activeKid[k]
	if !ok {
		return nil, false
	}
	return l.auth[id], true
}

// Credentials returns the login-only credentials.
func (l *AccountLog) Credentials() []*Credential {
	out := make([]*Credential, 0, len(l.creds))
	for _, c := range l.creds {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b *Credential) int { return bytes.Compare(a.ID, b.ID) })
	return out
}

// HasIdentity reports whether the bundle with this kid is an identity (current or superseded) of the account.
func (l *AccountLog) HasIdentity(k crypto.Kid) bool {
	for _, ep := range l.epochs {
		if ep.Identity.Kid() == k {
			return true
		}
	}
	return false
}

// EpochOf returns the account epoch with the given number, if the validated copy has it.
func (l *AccountLog) EpochOf(e uint64) (Epoch, bool) {
	if e >= uint64(len(l.epochs)) {
		return Epoch{}, false
	}
	return l.epochs[e], true
}

// EpochAt returns the epoch in force after entry s (the current epoch for s beyond the copy).
func (l *AccountLog) EpochAt(s uint64) Epoch { return l.epochAt(s) }

// epochAt returns the epoch in force after entry s.
func (l *AccountLog) epochAt(s uint64) Epoch {
	for i := len(l.epochs) - 1; i > 0; i-- {
		if l.epochs[i].Since <= s {
			return l.epochs[i]
		}
	}
	return l.epochs[0]
}

// IdentityAt returns the identity in force at position ref, after checking that ref is in the validated copy
// (SR-2: ErrRollback beyond the copy, ErrFork on a hash mismatch). Superseded reports a later rotate (AN-1).
func (l *AccountLog) IdentityAt(ref LogRef) (IdentityInfo, error) {
	if err := l.Contains(ref); err != nil {
		return IdentityInfo{}, err
	}
	ep := l.epochAt(ref.Seq)
	info := IdentityInfo{Epoch: ep.Epoch, Bundle: ep.Identity}
	next := ep.Epoch + 1
	if next < uint64(len(l.epochs)) {
		info.Superseded = true
		info.ByRotateAt = l.epochs[next].Since
	}
	return info, nil
}

// ActiveAt reports whether the authority with kid k was an active authority of the given kind in the state after
// entry s; kind "" matches every kind.
func (l *AccountLog) ActiveAt(k crypto.Kid, kind AuthorityKind, s uint64) (*Authority, bool) {
	for _, id := range l.order {
		a := l.auth[id]
		if a.Kid() != k {
			continue
		}
		if !a.ActiveAt(s) {
			continue
		}
		if kind == "" {
			return a, true
		}
		if a.Kind == kind {
			return a, true
		}
	}
	return nil, false
}

// Sync validates the log the server served against the copy and appends what extends it (FR-1, FR-2). A served
// branch that conflicts with the copy is a fork (ErrFork, FR-4) even if it contains a resolve-fork: a client never
// switches branches on its own. Only the user, on this device, can accept a resolution (Resolve).
func (l *AccountLog) Sync(served []*Entry) error {
	fresh, fork, err := l.compare(served)
	if err != nil {
		return err
	}
	if fork != noFork {
		return fail("FR-4", uint64(fork), ErrFork) //nolint:gosec // G115: fork ≥ 0 here
	}
	return l.appendAll(fresh)
}

// Resolution describes an accepted fork resolution (FR-5): the copy's entry at the first differing seq that the
// resolution abandons and the resolve-fork entry that abandons it.
type Resolution struct {
	Abandoned LogRef // the copy's entry at the fork point
	Resolve   LogRef // the resolve-fork entry of the accepted branch
}

// ForkPoint returns the first seq at which a served log differs from the copy, or false if it does not conflict
// with it (a malformed or shorter served log is reported by Sync).
func (l *AccountLog) ForkPoint(served []*Entry) (uint64, bool) {
	_, fork, _ := l.compare(served) // every error of compare comes with noFork
	if fork == noFork {
		return 0, false
	}
	return uint64(fork), true //nolint:gosec // G115: fork ≥ 0 here
}

// Resolve switches the copy to a served branch that resolves a fork (FR-5, 05 §5). It is called only after the
// user, on this device, compared both branches and chose the served one; Sync never switches. The served branch is
// accepted only if, with f the first seq at which it differs from the copy (the copy's own branch A, candidate B):
//
//   - B replays from genesis (LV, AL) and contains a resolve-fork whose abandoned position is exactly A's entry at f;
//   - its signer is a recovery authority that is active at A's head (never removed in A) and was active after f − 1;
//   - no entry of B from f to its head is signed by an authority that A lists as removed;
//   - every remove-authority in B from f on that removes an authority active at A's head is signed by an authority
//     active at A's head;
//   - no authority that A lists as removed is active in B at the first rotate after the resolve-fork or later (at
//     B's head while B has no such rotate): the resolution carries A's removals over (formal finding F3).
//
// Otherwise the copy is unchanged and the result is ErrFork (rule FR-5). On success the copy is B.
func (l *AccountLog) Resolve(served []*Entry) (Resolution, error) {
	f, _ := l.ForkPoint(served) // no fork: f = 0
	if f == 0 {
		return Resolution{}, fail("FR-5", 0, ErrFork)
	}
	start := served[0].Seq
	cand, err := ReplayAccount(l.id.ID, slices.Concat(l.entries[:f], served[f-start:]))
	if err != nil {
		return Resolution{}, &RuleError{Rule: "FR-5", Seq: f, Err: ErrFork, Cause: err}
	}
	own := l.entries[f].Ref()
	rf, ok := cand.resolutionOf(own)
	if !ok {
		return Resolution{}, fail("FR-5", f, ErrFork)
	}
	if err := l.checkResolution(cand, f, rf); err != nil {
		return Resolution{}, err
	}
	res := Resolution{Abandoned: own, Resolve: cand.entries[rf].Ref()}
	*l = *cand
	return res, nil
}

// resolutionOf returns the seq of the first resolve-fork whose abandoned position is exactly ab.
func (l *AccountLog) resolutionOf(ab LogRef) (uint64, bool) {
	for s := ab.Seq + 1; s < l.Len(); s++ {
		e := l.entries[s]
		if e.Type != TypeResolveFork {
			continue
		}
		var b ResolveForkBody
		_ = cbor.Unmarshal(e.Body, &b) // validated by replay
		if b.Abandoned == ab {
			return s, true
		}
	}
	return 0, false
}

// checkResolution checks the conditions of Resolve that compare the candidate branch cand with the own copy l for
// a fork at f resolved by the entry at rf.
func (l *AccountLog) checkResolution(cand *AccountLog, f, rf uint64) error {
	signer := cand.entries[rf].Sigs[0].Kid // replay checked: exactly one signature
	a, active := l.ActiveByKid(signer)
	if !active {
		return fail("FR-5", rf, ErrFork) // not active in the own branch: removed there, or unknown to it
	}
	if a.Kind != AuthorityRecovery {
		return fail("FR-5", rf, ErrFork)
	}
	if !a.ActiveAt(f - 1) {
		return fail("FR-5", rf, ErrFork)
	}
	for s := f; s < cand.Len(); s++ {
		if l.signedByRemoved(cand.entries[s]) {
			return fail("FR-5", s, ErrFork)
		}
		if !l.removalAllowed(cand.entries[s]) {
			return fail("FR-5", s, ErrFork)
		}
	}
	return l.removalsCarried(cand, rf)
}

// removalsCarried checks FR-5 (vi): from the first rotate after the resolve-fork at rf on (or at the candidate's
// head if it has none yet), no authority whose kid the own copy lists as removed is active in the candidate. The
// resolution must carry the own branch's removals over (05 §5 step 4); otherwise its rotation would seal the new AK
// to an authority this branch removed (formal finding F3).
func (l *AccountLog) removalsCarried(cand *AccountLog, rf uint64) error {
	from := cand.firstRotateAfter(rf)
	for _, k := range l.RemovedKids() {
		for s := from; s < cand.Len(); s++ {
			if _, active := cand.ActiveAt(k, "", s); active {
				return fail("FR-5", s, ErrFork)
			}
		}
	}
	return nil
}

// firstRotateAfter returns the seq of the first rotate after seq s, or the seq of the last entry if there is none.
func (l *AccountLog) firstRotateAfter(s uint64) uint64 {
	for i := s + 1; i < l.Len(); i++ {
		if l.entries[i].Type == TypeRotate {
			return i
		}
	}
	return l.Len() - 1
}

// signedByRemoved reports whether one of the entry's signatures is by an authority that the copy lists as removed.
func (l *AccountLog) signedByRemoved(e *Entry) bool {
	for _, sig := range e.Sigs {
		if l.removedKid(sig.Kid) {
			return true
		}
	}
	return false
}

// removedKid reports whether the copy lists a removed authority with kid k.
func (l *AccountLog) removedKid(k crypto.Kid) bool {
	for _, id := range l.order {
		a := l.auth[id]
		if a.Kid() != k {
			continue
		}
		if a.Removed {
			return true
		}
	}
	return false
}

// removalAllowed reports whether an entry of a candidate branch may stand: anything but a remove-authority, a
// removal of an authority that is not active in the copy, or a removal signed by an authority active in the copy.
func (l *AccountLog) removalAllowed(e *Entry) bool {
	if e.Type != TypeRemoveAuthority {
		return true
	}
	var b RemoveAuthorityBody
	_ = cbor.Unmarshal(e.Body, &b) // validated by replay
	victim, ok := l.auth[b.Authority]
	if !ok {
		return true
	}
	if victim.Removed {
		return true
	}
	_, active := l.ActiveByKid(e.Sigs[0].Kid) // replay checked: exactly one signature
	return active
}

// RemovedKids returns the kids of every authority the copy lists as removed.
func (l *AccountLog) RemovedKids() []crypto.Kid {
	var out []crypto.Kid
	for _, id := range l.order {
		a := l.auth[id]
		if a.Removed {
			out = append(out, a.Kid())
		}
	}
	return out
}

// appendAll appends entries in order and stops at the first invalid one.
func (l *AccountLog) appendAll(entries []*Entry) error {
	for _, e := range entries {
		if err := l.Append(e); err != nil {
			return err
		}
	}
	return nil
}

// Append validates the next entry (LV-1…LV-9, AL-1…AL-10) and applies it. On error the copy is unchanged.
func (l *AccountLog) Append(e *Entry) error {
	if err := l.admit(e); err != nil {
		return err
	}
	if err := checkAccountFields(e); err != nil {
		return err
	}
	h := e.Hash()
	if e.Seq == 0 {
		return l.genesis(e, h)
	}
	if err := l.checkPending(e); err != nil {
		return err
	}
	return l.apply(e, h)
}

// checkAccountFields checks LV-3 for fields account logs never carry.
func checkAccountFields(e *Entry) error {
	if e.Signers != nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if e.OrgRef != nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if e.Proposal != nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	return nil
}

// checkPending enforces AL-5: while a rotation is pending only remove-authority and rotate are valid.
func (l *AccountLog) checkPending(e *Entry) error {
	if !l.pending {
		return nil
	}
	switch e.Type {
	case TypeRemoveAuthority, TypeRotate:
		return nil
	default:
		return fail("AL-5", e.Seq, ErrMalformed)
	}
}

// apply dispatches a non-genesis entry by type.
func (l *AccountLog) apply(e *Entry, h Hash) error {
	switch e.Type {
	case TypeAddAuthority:
		return l.addAuthority(e, h)
	case TypeRemoveAuthority:
		return l.removeAuthority(e, h)
	case TypeRotate:
		return l.rotate(e, h)
	case TypeSetMinVersion:
		return l.setMinVersion(e, h)
	case TypeAddCredential:
		return l.addCredential(e, h)
	case TypeRemoveCredential:
		return l.removeCredential(e, h)
	case TypeResolveFork:
		return l.resolveFork(e, h)
	default:
		return fail("LV-3", e.Seq, ErrMalformed)
	}
}

// genesis validates and applies the genesis entry (AL-1).
func (l *AccountLog) genesis(e *Entry, h Hash) error {
	if e.Type != TypeGenesis {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	var b GenesisBody
	if err := decodeBody(e, "LV-3", &b); err != nil {
		return err
	}
	if b.Account != l.id.ID {
		return fail("AL-1", e.Seq, ErrMalformed)
	}
	if b.Authority.Kind != AuthorityDevice {
		return fail("AL-1", e.Seq, ErrMalformed)
	}
	if err := checkMinVersion(e, "AL-1", b.MinVersion, 0); err != nil {
		return err
	}
	if err := checkRecord(e, &b.Authority); err != nil {
		return err
	}
	// LV-6: exactly the identity and the authority of the body. Equal kids would duplicate a signature (LV-4).
	core := e.Core()
	if err := l.verifyExact(e, core, b.Identity.B, b.Authority.Bundle.B); err != nil {
		return err
	}
	ik := b.Identity.B.Kid()
	l.genesisKid = ik
	l.epochs = []Epoch{{Epoch: 0, Identity: b.Identity.B, Since: 0, Entry: h, AKCommit: b.AKCommit,
		Signer: b.Authority.ID}}
	l.minVersion = b.MinVersion
	l.personalVault = b.PersonalVault
	l.everKids[ik] = true
	l.addRecord(b.Authority, e.Seq, h, b.Authority.ID)
	l.push(e, h)
	return nil
}

// verifyExact checks that the signature set is exactly {a, b} (LV-6) and both verify (LV-5).
func (l *AccountLog) verifyExact(e *Entry, core []byte, a, b *crypto.Bundle) error {
	if len(e.Sigs) != 2 {
		return fail("LV-6", e.Seq, ErrUnauthorised)
	}
	want := []*crypto.Bundle{a, b}
	slices.SortFunc(want, func(x, y *crypto.Bundle) int { return compareKid(x.Kid(), y.Kid()) })
	for i, s := range e.Sigs {
		if s.Kid != want[i].Kid() {
			return fail("LV-6", e.Seq, ErrUnauthorised)
		}
	}
	for i, s := range e.Sigs {
		if err := verifySig(e, core, s, want[i]); err != nil {
			return err
		}
	}
	return nil
}

func compareKid(a, b crypto.Kid) int { return bytes.Compare(a[:], b[:]) }

// supportedVersion is the highest format version this client implements (the allow-list is 1…supportedVersion).
// It is a variable only so that tests can exercise set-min-version, which no v1 client can accept otherwise.
var supportedVersion uint64 = Version

// checkMinVersion checks min_version against the allow-list (AL-1, AL-7): above the current value and not above the
// highest version this client supports.
func checkMinVersion(e *Entry, rule string, v, current uint64) error {
	if v <= current {
		return fail(rule, e.Seq, ErrMalformed)
	}
	if v > supportedVersion {
		return fail(rule, e.Seq, ErrUnsupportedVersion)
	}
	return nil
}

// oneSigner checks that exactly one active authority other than an emergency authority signed (LV-6, SR-1, AL-14)
// and its signature verifies (LV-5). It returns the signer.
func (l *AccountLog) oneSigner(e *Entry) (*Authority, error) {
	a, err := l.anySigner(e)
	if err != nil {
		return nil, err
	}
	if a.Kind == AuthorityEmergency {
		return nil, fail("AL-14", e.Seq, ErrUnauthorised)
	}
	return a, nil
}

// anySigner checks that exactly one active authority signed (LV-6, SR-1) and its signature verifies (LV-5). It
// returns the signer.
func (l *AccountLog) anySigner(e *Entry) (*Authority, error) {
	if len(e.Sigs) != 1 {
		return nil, fail("LV-6", e.Seq, ErrUnauthorised)
	}
	s := e.Sigs[0]
	a, ok := l.ActiveByKid(s.Kid)
	if !ok {
		return nil, fail("SR-1", e.Seq, ErrUnauthorised)
	}
	if err := verifySig(e, e.Core(), s, a.Bundle.B); err != nil {
		return nil, err
	}
	return a, nil
}

// checkRecord checks AU-1 (exactly the optional keys of the record's kind) and the name size.
func checkRecord(e *Entry, r *AuthorityRecord) error {
	if !recordShape(r) {
		return fail("AU-1", e.Seq, ErrMalformed)
	}
	if !nameSize(r.Name) {
		return fail("AU-1", e.Seq, ErrMalformed)
	}
	return nil
}

// recordShape reports whether a record carries exactly the optional keys of its kind (AU-1, AB-1).
func recordShape(r *AuthorityRecord) bool {
	switch r.Kind {
	case AuthorityDevice:
		return all(r.Bind == nil, len(r.CredentialID) == 0, r.Synced == nil, validStorage(r.Storage), r.Set == nil,
			r.Index == nil, r.Emergency == nil)
	case AuthorityPasskey:
		return all(r.Bind != nil, credentialSize(r.CredentialID), r.Synced != nil, r.Storage == "", r.Set == nil,
			r.Index == nil, r.Emergency == nil)
	case AuthorityRecovery:
		return all(r.Bind != nil, len(r.CredentialID) == 0, r.Synced == nil, r.Storage == "", r.Set != nil,
			recoveryIndex(r.Index), r.Emergency == nil)
	case AuthorityEmergency:
		return all(r.Bind != nil, len(r.CredentialID) == 0, r.Synced == nil, r.Storage == "", r.Set == nil,
			r.Index == nil, r.Emergency != nil)
	default:
		return false
	}
}

func validStorage(s string) bool {
	switch s {
	case StorageHardware, StorageSoftware:
		return true
	default:
		return false
	}
}

func recoveryIndex(i *uint64) bool {
	if i == nil {
		return false
	}
	return *i <= MaxRecoveryIndex
}

func credentialSize(c []byte) bool {
	if len(c) == 0 {
		return false
	}
	return len(c) <= MaxCredentialID
}

func nameSize(n []byte) bool {
	if len(n) < crypto.Overhead {
		return false
	}
	return len(n) <= MaxNameCiphertext
}

// all reports whether every condition holds.
func all(conds ...bool) bool {
	for _, c := range conds {
		if !c {
			return false
		}
	}
	return true
}

// addRecord adds an authority to the state.
func (l *AccountLog) addRecord(r AuthorityRecord, seq uint64, h Hash, by ID) {
	a := &Authority{AuthorityRecord: r, Added: seq, AddedEntry: h, AddedBy: by}
	l.auth[r.ID] = a
	l.order = append(l.order, r.ID)
	l.activeKid[a.Kid()] = r.ID
	l.everKids[a.Kid()] = true
}

// addAuthority validates and applies add-authority (AL-2, AL-3).
func (l *AccountLog) addAuthority(e *Entry, h Hash) error {
	var b AddAuthorityBody
	if err := decodeBody(e, "LV-3", &b); err != nil {
		return err
	}
	signer, err := l.anySigner(e)
	if err != nil {
		return err
	}
	if err := checkRecord(e, &b.Authority); err != nil {
		return err
	}
	if err := checkAdder(e, signer, &b.Authority); err != nil {
		return err
	}
	if err := l.checkNewAuthority(e, &b.Authority); err != nil {
		return err
	}
	l.addRecord(b.Authority, e.Seq, h, signer.ID)
	l.push(e, h)
	return nil
}

// checkAdder enforces AL-13 and AL-14 for the signer of add-authority: an emergency authority adds only devices
// (the activation entry) and never another emergency authority.
func checkAdder(e *Entry, signer *Authority, r *AuthorityRecord) error {
	if signer.Kind != AuthorityEmergency {
		return nil
	}
	if r.Kind != AuthorityDevice {
		return fail("AL-14", e.Seq, ErrUnauthorised)
	}
	return nil
}

// checkNewAuthority checks AL-2 (and AL-13 for emergency authorities) against the state.
func (l *AccountLog) checkNewAuthority(e *Entry, r *AuthorityRecord) error {
	if _, ok := l.auth[r.ID]; ok {
		return fail("AL-2", e.Seq, ErrMalformed)
	}
	k := r.Bundle.B.Kid()
	if _, ok := l.activeKid[k]; ok {
		return fail("AL-2", e.Seq, ErrMalformed)
	}
	if l.HasIdentity(k) {
		return fail("AL-2", e.Seq, ErrMalformed)
	}
	if len(l.activeKid) >= MaxActiveAuthorities {
		return fail("AL-2", e.Seq, ErrMalformed)
	}
	if r.Kind == AuthorityEmergency {
		return l.checkEmergency(e, r.Emergency)
	}
	if r.Kind != AuthorityPasskey {
		return nil
	}
	if l.credentialInUse(r.CredentialID) {
		return fail("AL-2", e.Seq, ErrMalformed)
	}
	return nil
}

// checkEmergency checks AL-13: the parameters and that no other emergency authority is active.
func (l *AccountLog) checkEmergency(e *Entry, p *EmergencyParams) error {
	if _, ok := l.ActiveEmergency(); ok {
		return fail("AL-13", e.Seq, ErrMalformed)
	}
	if !validEmergency(p, l.id.ID) {
		return fail("AL-13", e.Seq, ErrMalformed)
	}
	return nil
}

// validEmergency reports whether emergency parameters satisfy AL-13 for the account own.
func validEmergency(p *EmergencyParams, own ID) bool {
	n := uint64(len(p.Trustees))
	if p.Threshold < MinEmergencyThreshold {
		return false
	}
	if p.Threshold > n {
		return false
	}
	if n > MaxTrustees {
		return false
	}
	if p.Wait < MinEmergencyWait {
		return false
	}
	if p.Wait > MaxEmergencyWait {
		return false
	}
	for _, t := range p.Trustees {
		if t.Account == own {
			return false
		}
	}
	for i := 1; i < len(p.Trustees); i++ {
		if !idLess(p.Trustees[i-1].Account, p.Trustees[i].Account) {
			return false
		}
	}
	return true
}

// ActiveEmergency returns the active emergency authority, if there is one (AL-13: at most one).
func (l *AccountLog) ActiveEmergency() (*Authority, bool) {
	for _, id := range l.order {
		a := l.auth[id]
		if a.Kind != AuthorityEmergency {
			continue
		}
		if a.Removed {
			continue
		}
		return a, true
	}
	return nil, false
}

// credentialInUse reports whether a credential id belongs to an active passkey or a login-only credential.
func (l *AccountLog) credentialInUse(c []byte) bool {
	if _, ok := l.creds[string(c)]; ok {
		return true
	}
	for _, id := range l.activeKid {
		if bytes.Equal(l.auth[id].CredentialID, c) {
			return true
		}
	}
	return false
}

// removeAuthority validates and applies remove-authority (AL-4).
func (l *AccountLog) removeAuthority(e *Entry, h Hash) error {
	var b RemoveAuthorityBody
	if err := decodeBody(e, "LV-3", &b); err != nil {
		return err
	}
	signer, err := l.oneSigner(e)
	if err != nil {
		return err
	}
	if signer.ID == b.Authority {
		return fail("LV-6", e.Seq, ErrUnauthorised)
	}
	t, ok := l.auth[b.Authority]
	if !ok {
		return fail("AL-4", e.Seq, ErrMalformed)
	}
	if t.Removed {
		return fail("AL-4", e.Seq, ErrMalformed)
	}
	if !l.deviceRemainsWithout(t.ID) {
		return fail("AL-4", e.Seq, ErrMalformed)
	}
	t.Removed = true
	t.RemovedAt = e.Seq
	delete(l.activeKid, t.Kid())
	l.pending = true
	l.push(e, h)
	return nil
}

// deviceRemainsWithout reports whether an active device authority other than id exists.
func (l *AccountLog) deviceRemainsWithout(id ID) bool {
	for _, a := range l.activeKid {
		if a == id {
			continue
		}
		if l.auth[a].Kind == AuthorityDevice {
			return true
		}
	}
	return false
}

// rotate validates and applies an account-log rotate (AL-6).
func (l *AccountLog) rotate(e *Entry, h Hash) error {
	var b RotateBody
	if err := decodeBody(e, "LV-3", &b); err != nil {
		return err
	}
	if !validReason(b.Reason) {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	device, err := l.rotateSigners(e, b.Identity.B)
	if err != nil {
		return err
	}
	cur := l.Epoch()
	if b.Epoch != cur.Epoch+1 {
		return fail("AL-6", e.Seq, ErrMalformed)
	}
	ik := b.Identity.B.Kid()
	if l.everKids[ik] {
		return fail("AL-6", e.Seq, ErrMalformed)
	}
	if b.PersonalEpoch != l.personalEpoch+1 {
		return fail("AL-6", e.Seq, ErrMalformed)
	}
	l.epochs = append(l.epochs, Epoch{Epoch: b.Epoch, Identity: b.Identity.B, Since: e.Seq, Entry: h,
		AKCommit: b.AKCommit, AKPrev: b.AKPrev, Signer: device.ID, Reason: b.Reason})
	l.everKids[ik] = true
	l.personalEpoch = b.PersonalEpoch
	l.pending = false
	l.push(e, h)
	return nil
}

// rotateSigners checks that rotate is signed by exactly one active device authority and the new identity (LV-6,
// SR-1) and verifies both signatures (LV-5). It returns the device authority.
func (l *AccountLog) rotateSigners(e *Entry, identity *crypto.Bundle) (*Authority, error) {
	if len(e.Sigs) != 2 {
		return nil, fail("LV-6", e.Seq, ErrUnauthorised)
	}
	idx := slices.IndexFunc(e.Sigs, func(s SignerSig) bool { return s.Kid == identity.Kid() })
	if idx < 0 {
		return nil, fail("LV-6", e.Seq, ErrUnauthorised)
	}
	other := e.Sigs[1-idx]
	device, ok := l.ActiveByKid(other.Kid)
	if !ok {
		return nil, fail("SR-1", e.Seq, ErrUnauthorised)
	}
	if device.Kind != AuthorityDevice {
		return nil, fail("LV-6", e.Seq, ErrUnauthorised)
	}
	core := e.Core()
	if err := verifySig(e, core, e.Sigs[idx], identity); err != nil {
		return nil, err
	}
	if err := verifySig(e, core, other, device.Bundle.B); err != nil {
		return nil, err
	}
	return device, nil
}

func validReason(r string) bool {
	switch r {
	case ReasonRemoval, ReasonRecovery, ReasonFork, ReasonScheduled:
		return true
	default:
		return false
	}
}

// setMinVersion validates and applies set-min-version (AL-7).
func (l *AccountLog) setMinVersion(e *Entry, h Hash) error {
	var b SetMinVersionBody
	if err := decodeBody(e, "LV-3", &b); err != nil {
		return err
	}
	if _, err := l.oneSigner(e); err != nil {
		return err
	}
	if err := checkMinVersion(e, "AL-7", b.MinVersion, l.minVersion); err != nil {
		return err
	}
	l.minVersion = b.MinVersion
	l.push(e, h)
	return nil
}

// addCredential validates and applies add-credential (AL-8).
func (l *AccountLog) addCredential(e *Entry, h Hash) error {
	var b AddCredentialBody
	if err := decodeBody(e, "LV-3", &b); err != nil {
		return err
	}
	if _, err := l.oneSigner(e); err != nil {
		return err
	}
	if !credentialSize(b.CredentialID) {
		return fail("AL-8", e.Seq, ErrMalformed)
	}
	if !nameSize(b.Name) {
		return fail("AL-8", e.Seq, ErrMalformed)
	}
	if l.credentialInUse(b.CredentialID) {
		return fail("AL-8", e.Seq, ErrMalformed)
	}
	l.creds[string(b.CredentialID)] = &Credential{ID: b.CredentialID, Name: b.Name, Added: e.Seq}
	l.push(e, h)
	return nil
}

// removeCredential validates and applies remove-credential (AL-8).
func (l *AccountLog) removeCredential(e *Entry, h Hash) error {
	var b RemoveCredentialBody
	if err := decodeBody(e, "LV-3", &b); err != nil {
		return err
	}
	if _, err := l.oneSigner(e); err != nil {
		return err
	}
	if _, ok := l.creds[string(b.CredentialID)]; !ok {
		return fail("AL-8", e.Seq, ErrMalformed)
	}
	delete(l.creds, string(b.CredentialID))
	l.push(e, h)
	return nil
}

// resolveFork validates and applies resolve-fork (AL-9).
func (l *AccountLog) resolveFork(e *Entry, h Hash) error {
	var b ResolveForkBody
	if err := decodeBody(e, "LV-3", &b); err != nil {
		return err
	}
	ab := b.Abandoned
	if ab.Seq == 0 {
		return fail("AL-9", e.Seq, ErrMalformed)
	}
	if l.Contains(ab) == nil {
		return fail("AL-9", e.Seq, ErrMalformed)
	}
	if ab.Seq >= e.Seq {
		return fail("AL-9", e.Seq, ErrMalformed)
	}
	signer, err := l.oneSigner(e)
	if err != nil {
		return err
	}
	if signer.Kind != AuthorityRecovery {
		return fail("LV-6", e.Seq, ErrUnauthorised)
	}
	if !signer.ActiveAt(ab.Seq - 1) {
		return fail("LV-6", e.Seq, ErrUnauthorised)
	}
	l.pending = true
	l.push(e, h)
	return nil
}

// AKContext is the ctx of an AK envelope (02 §10, op "ak").
type AKContext struct {
	Op      string `cbor:"op"`
	Account ID     `cbor:"account"`
	Entry   Hash   `cbor:"entry"`
	Pairing *ID    `cbor:"pairing,omitempty"`
}

// AKPayload is the payload of an AK envelope (02 §10): the AK and, for pairing envelopes only, the handover.
type AKPayload struct {
	AK       []byte   `cbor:"ak"`
	Handover *RawCBOR `cbor:"handover,omitempty"`
}

// AKContextBytes returns CBOR(ctx) of an AK envelope naming entry (AK-3).
func AKContextBytes(account ID, entry Hash, pairing *ID) []byte {
	return mustMarshal(AKContext{Op: "ak", Account: account, Entry: entry, Pairing: pairing})
}

// AKDelivery describes an entry that delivers an AK to an authority.
type AKDelivery struct {
	Entry  LogRef
	Sender *Authority // the authority that signed the entry and seals the envelope
	Epoch  uint64     // the epoch whose AK the envelope carries
}

// LatestAKDelivery returns the newest entry that addressed the active authority with kid k (AK-3): its
// add-authority or a later rotate signed by another device. The genesis authority before any rotation has no
// delivery (it holds AK_0 locally).
func (l *AccountLog) LatestAKDelivery(k crypto.Kid) (AKDelivery, bool) {
	a, ok := l.ActiveByKid(k)
	if !ok {
		return AKDelivery{}, false
	}
	for i := len(l.epochs) - 1; i > 0; i-- {
		ep := l.epochs[i]
		if ep.Since <= a.Added {
			break
		}
		if ep.Signer == a.ID {
			continue
		}
		return l.delivery(ep.Since, ep.Signer), true
	}
	if a.Added == 0 {
		return AKDelivery{}, false
	}
	return l.delivery(a.Added, a.AddedBy), true
}

// delivery builds the AKDelivery of the entry at seq signed by the authority signer.
func (l *AccountLog) delivery(seq uint64, signer ID) AKDelivery {
	return AKDelivery{Entry: LogRef{Seq: seq, Hash: l.hashes[seq]}, Sender: l.auth[signer], Epoch: l.epochAt(seq).Epoch}
}

// deliveryFor returns the AK delivery of the entry with hash h to the authority with kid k, as AK-3 requires: the
// entry is in the validated log, addresses the authority, and its signer is the envelope's sender.
func (l *AccountLog) deliveryFor(h Hash, k crypto.Kid) (AKDelivery, bool) {
	seq, ok := l.Find(h)
	if !ok {
		return AKDelivery{}, false
	}
	e := l.entries[seq]
	switch e.Type {
	case TypeAddAuthority:
		var b AddAuthorityBody
		_ = cbor.Unmarshal(e.Body, &b) // validated on append
		if b.Authority.Bundle.B.Kid() != k {
			return AKDelivery{}, false
		}
		return l.delivery(seq, l.auth[b.Authority.ID].AddedBy), true
	case TypeRotate:
		ep := l.epochAt(seq)
		r, ok := l.ActiveAt(k, "", seq)
		if !ok {
			return AKDelivery{}, false
		}
		if ep.Signer == r.ID {
			return AKDelivery{}, false
		}
		return l.delivery(seq, ep.Signer), true
	default:
		return AKDelivery{}, false
	}
}

// OpenAK opens an AK envelope addressed to recipient that names the entry with hash entry (AK-2, AK-3, AL-3, AL-6):
// the entry must be in the validated log and address the recipient, the envelope must come from the authority
// that signed the entry, carry exactly the expected ctx (with pairing for pairing envelopes) and an AK that matches
// ak_commit of the epoch in force after the entry. It returns the AK and the raw handover (pairing only). Every
// failure is ErrEnvelope.
func (l *AccountLog) OpenAK(recipient *crypto.AuthorityKeys, entry Hash, pairing *ID, envelope []byte) (crypto.Secret,
	[]byte, error) {
	d, ok := l.deliveryFor(entry, recipient.Kid())
	if !ok {
		return nil, nil, fail("AK-3", 0, ErrEnvelope)
	}
	pt, err := crypto.SCOpen(recipient, d.Sender.Bundle.B, AKContextBytes(l.id.ID, entry, pairing), envelope)
	if err != nil {
		return nil, nil, &RuleError{Rule: "AK-3", Seq: d.Entry.Seq, Err: ErrEnvelope, Cause: err}
	}
	var p AKPayload
	if err := cbor.Unmarshal(pt, &p); err != nil {
		return nil, nil, fail("AK-3", d.Entry.Seq, ErrEnvelope)
	}
	if len(p.AK) != crypto.KeySize {
		return nil, nil, fail("AK-3", d.Entry.Seq, ErrEnvelope)
	}
	if err := checkHandover(pairing, p.Handover); err != nil {
		return nil, nil, fail("AK-3", d.Entry.Seq, ErrEnvelope)
	}
	ak := crypto.Secret(p.AK)
	if AKCommit(l.id.ID, d.Epoch, ak) != l.epochs[d.Epoch].AKCommit {
		return nil, nil, fail("AK-2", d.Entry.Seq, ErrEnvelope)
	}
	return ak, rawBytes(p.Handover), nil
}

// rawBytes returns the bytes of an optional embedded item (nil if absent).
func rawBytes(r *RawCBOR) []byte {
	if r == nil {
		return nil
	}
	return *r
}

// checkHandover allows a handover only in pairing envelopes (02 §10).
func checkHandover(pairing *ID, handover *RawCBOR) error {
	if pairing != nil {
		return nil
	}
	if handover != nil {
		return ErrEnvelope
	}
	return nil
}

// OptionalRaw wraps encoded CBOR for an optional embedded field: nil or empty input means absent.
func OptionalRaw(b []byte) *RawCBOR {
	if len(b) == 0 {
		return nil
	}
	r := RawCBOR(b)
	return &r
}
