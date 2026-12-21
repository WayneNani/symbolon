package logs

import (
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/oidc"
)

// Team features of the org log (spec/13): the quorum threshold (QR-1, OL-2), org policies (OL-7, PO-1…PO-5) and the
// proposal relay (QU-5, QR-2…QR-6).

// PolicyLevel is the policy level of this client (13 PO-5): the policy keys it knows and how it enforces them. A
// policy whose min_client is higher is unsupported. Level 1 knows the keys up to admin_access, level 2 adds icons,
// level 3 adds idp (spec/24 IP-4).
const PolicyLevel = 3

// ErrUnsupportedPolicy: the org's policy has a key this client does not know (not listed as optional) or requires a
// higher client level (13 PO-4, PO-5). The org log stays valid; the org's vaults must not be used.
const ErrUnsupportedPolicy Error = "logs: unsupported org policy"

// Values of the policy keys of v1 (13 PO-2).
const (
	ShareLinksAllow    = "allow"
	ShareLinksPassword = "password"
	ShareLinksForbid   = "forbid"
	StorageAny         = "any"
	IconsAllow         = "allow"
	IconsForbid        = "forbid"
)

// Policy keys of v1 (13 PO-2).
const (
	PolicyShareLinks        = "share_links"
	PolicyShareLinkMaxDays  = "share_link_max_days"
	PolicyShareLinkMaxViews = "share_link_max_views"
	PolicyMinClient         = "min_client"
	PolicyDeviceStorage     = "device_storage"
	PolicySSHConfirm        = "ssh_confirm"
	PolicyBreachCheck       = "breach_check"
	PolicyExport            = "export"
	PolicyAdminAccess       = "admin_access"
	PolicyIcons             = "icons"
	PolicyIdP               = "idp"
)

// IdPPolicy is the value of the policy key idp (spec/24 IP-4): org vaults need a recent login at this OpenID
// Connect issuer for this client id, at most MaxAge seconds old, with Group in the groups claim unless Group is
// empty. All four members are required (canonical CBOR).
type IdPPolicy struct {
	Issuer   string `cbor:"issuer"`
	ClientID string `cbor:"client_id"`
	MaxAge   uint64 `cbor:"max_age"`
	Group    string `cbor:"group"`
}

// Check checks the schema of IP-4 (oidc.ErrPolicy).
func (v *IdPPolicy) Check() error {
	if err := oidc.CheckIssuer(v.Issuer); err != nil {
		return err
	}
	if err := oidc.CheckClientID(v.ClientID); err != nil {
		return err
	}
	if err := oidc.CheckMaxAge(v.MaxAge); err != nil {
		return err
	}
	return oidc.CheckGroup(v.Group)
}

// Limits of the share-link keys (08: lifetime at most 30 days, at most 100 views).
const (
	maxShareDays  = 30
	maxShareViews = 100
)

// Policy is the decoded policy of an org (13 §3). Unknown lists the keys this client does not know and that the
// policy did not mark optional (PO-4).
type Policy struct {
	ShareLinks        string
	ShareLinkMaxDays  uint64
	ShareLinkMaxViews uint64
	MinClient         uint64
	DeviceStorage     string
	SSHConfirm        bool
	BreachCheck       bool
	Export            bool
	AdminAccess       bool
	Icons             string
	IdP               *IdPPolicy // nil: no IdP requirement (IP-4)
	Unknown           []string
}

// DefaultPolicy returns the policy of an org without set-policy (PO-1).
func DefaultPolicy() *Policy {
	return &Policy{ShareLinks: ShareLinksAllow, ShareLinkMaxDays: maxShareDays, ShareLinkMaxViews: maxShareViews,
		MinClient: 1, DeviceStorage: StorageAny, BreachCheck: true, Export: true, Icons: IconsAllow}
}

// Supported returns ErrUnsupportedPolicy if the policy has an unknown key outside "optional" (PO-4) or requires a
// client level above PolicyLevel (PO-5).
func (p *Policy) Supported() error {
	if len(p.Unknown) > 0 {
		return fail("PO-4", 0, ErrUnsupportedPolicy)
	}
	if p.MinClient > PolicyLevel {
		return fail("PO-5", 0, ErrUnsupportedPolicy)
	}
	return nil
}

// SetPolicyBody is the body of set-policy (03 §6, 13 §3). Policy and Optional must not be nil.
type SetPolicyBody struct {
	Policy   map[string]RawCBOR `cbor:"policy"`
	Optional []string           `cbor:"optional"`
}

// Body returns the set-policy body that states every key of v1 with its value in p (Unknown is not written). The
// key icons is listed in optional: clients that do not know it predate website icons and send no icon requests, so
// they may ignore it (13 PO-4, 19 IC-4). The key idp is written only when set (absent means no requirement) and is
// never optional (spec/24 IP-4a).
func (p *Policy) Body() SetPolicyBody {
	m := map[string]RawCBOR{
		PolicyShareLinks:        mustMarshal(p.ShareLinks),
		PolicyShareLinkMaxDays:  mustMarshal(p.ShareLinkMaxDays),
		PolicyShareLinkMaxViews: mustMarshal(p.ShareLinkMaxViews),
		PolicyMinClient:         mustMarshal(p.MinClient),
		PolicyDeviceStorage:     mustMarshal(p.DeviceStorage),
		PolicySSHConfirm:        mustMarshal(p.SSHConfirm),
		PolicyBreachCheck:       mustMarshal(p.BreachCheck),
		PolicyExport:            mustMarshal(p.Export),
		PolicyAdminAccess:       mustMarshal(p.AdminAccess),
		PolicyIcons:             mustMarshal(p.Icons),
	}
	if p.IdP != nil {
		m[PolicyIdP] = mustMarshal(*p.IdP)
	}
	return SetPolicyBody{Policy: m, Optional: []string{PolicyIcons}}
}

// policyKey decodes the value of one known key into the policy; false if it violates the key's schema (PO-3).
type policyKey func(raw RawCBOR, p *Policy) bool

var policyKeys = map[string]policyKey{
	PolicyShareLinks: func(r RawCBOR, p *Policy) bool {
		return decodeEnum(r, &p.ShareLinks, ShareLinksAllow, ShareLinksPassword, ShareLinksForbid)
	},
	PolicyShareLinkMaxDays:  func(r RawCBOR, p *Policy) bool { return decodeRange(r, &p.ShareLinkMaxDays, 1, maxShareDays) },
	PolicyShareLinkMaxViews: func(r RawCBOR, p *Policy) bool { return decodeRange(r, &p.ShareLinkMaxViews, 1, maxShareViews) },
	PolicyMinClient:         func(r RawCBOR, p *Policy) bool { return decodeRange(r, &p.MinClient, 1, ^uint64(0)) },
	PolicyDeviceStorage: func(r RawCBOR, p *Policy) bool {
		return decodeEnum(r, &p.DeviceStorage, StorageAny, StorageHardware)
	},
	PolicySSHConfirm:  func(r RawCBOR, p *Policy) bool { return decodeBool(r, &p.SSHConfirm) },
	PolicyBreachCheck: func(r RawCBOR, p *Policy) bool { return decodeBool(r, &p.BreachCheck) },
	PolicyExport:      func(r RawCBOR, p *Policy) bool { return decodeBool(r, &p.Export) },
	PolicyAdminAccess: func(r RawCBOR, p *Policy) bool { return decodeBool(r, &p.AdminAccess) },
	PolicyIcons:       func(r RawCBOR, p *Policy) bool { return decodeEnum(r, &p.Icons, IconsAllow, IconsForbid) },
	PolicyIdP:         decodeIdP,
}

// decodeIdP decodes the value of idp (IP-4): canonical CBOR of IdPPolicy within the schema.
func decodeIdP(r RawCBOR, p *Policy) bool {
	var v IdPPolicy
	if cbor.Unmarshal(r, &v) != nil {
		return false
	}
	if v.Check() != nil {
		return false
	}
	p.IdP = &v
	return true
}

func decodeBool(r RawCBOR, out *bool) bool { return cbor.Unmarshal(r, out) == nil }

// decodeRange decodes a uint in [lo, hi]; lo ≥ 1, so a value that does not decode (v stays 0) is out of range.
func decodeRange(r RawCBOR, out *uint64, lo, hi uint64) bool {
	var v uint64
	_ = cbor.Unmarshal(r, &v)
	if v < lo {
		return false
	}
	if v > hi {
		return false
	}
	*out = v
	return true
}

// decodeEnum decodes one of the allowed texts; a value that does not decode (v stays "") is never allowed.
func decodeEnum(r RawCBOR, out *string, allowed ...string) bool {
	var v string
	_ = cbor.Unmarshal(r, &v)
	if !slices.Contains(allowed, v) {
		return false
	}
	*out = v
	return true
}

// decodePolicy decodes a set-policy body (PO-1…PO-4): optional sorted, unique and naming keys of the policy; known
// keys strictly; unknown keys canonical CBOR, recorded unless optional.
func decodePolicy(seq uint64, b *SetPolicyBody) (*Policy, error) {
	if b.Policy == nil {
		return nil, fail("LV-3", seq, ErrMalformed)
	}
	if b.Optional == nil {
		return nil, fail("LV-3", seq, ErrMalformed)
	}
	for i := 1; i < len(b.Optional); i++ {
		if b.Optional[i-1] >= b.Optional[i] {
			return nil, fail("PO-4", seq, ErrMalformed)
		}
	}
	for _, k := range b.Optional {
		if _, ok := b.Policy[k]; !ok {
			return nil, fail("PO-4", seq, ErrMalformed)
		}
	}
	keys := make([]string, 0, len(b.Policy))
	for k := range b.Policy {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	p := DefaultPolicy()
	for _, k := range keys {
		if err := p.decodeKey(seq, k, b.Policy[k], b.Optional); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// decodeKey decodes one key of a policy: a known key by its schema (PO-3), an unknown one generically (canonical
// CBOR) and recorded in Unknown unless optional (PO-4).
func (p *Policy) decodeKey(seq uint64, k string, raw RawCBOR, optional []string) error {
	dec, known := policyKeys[k]
	if known {
		if !dec(raw, p) {
			return fail("PO-3", seq, ErrMalformed)
		}
		return nil
	}
	var v any
	if err := cbor.Unmarshal(raw, &v); err != nil {
		return &RuleError{Rule: "PO-3", Seq: seq, Err: ErrMalformed, Cause: err}
	}
	if !slices.Contains(optional, k) {
		p.Unknown = append(p.Unknown, k)
	}
	return nil
}

// SetThresholdBody is the body of set-threshold.
type SetThresholdBody struct {
	Threshold uint64 `cbor:"threshold"`
}

// setThreshold decodes set-threshold (quorum, OL-2: 1 ≤ threshold ≤ owners and admins).
func (o *OrgLog) setThreshold(e *Entry) (orgOp, error) {
	var b SetThresholdBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	if b.Threshold < 1 {
		return orgOp{}, fail("OL-2", e.Seq, ErrMalformed)
	}
	if b.Threshold > o.adminCount(e.Seq-1) {
		return orgOp{}, fail("OL-2", e.Seq, ErrMalformed)
	}
	return orgOp{quorum: true, apply: func([]resolved) { o.thresholds.set(e.Seq, b.Threshold) }}, nil
}

// setPolicy decodes set-policy (quorum, OL-7, PO-1…PO-4).
func (o *OrgLog) setPolicy(e *Entry) (orgOp, error) {
	var b SetPolicyBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	p, err := decodePolicy(e.Seq, &b)
	if err != nil {
		return orgOp{}, err
	}
	return orgOp{quorum: true, apply: func([]resolved) { o.policies.set(e.Seq, p) }}, nil
}

// adminsRemain checks OL-2 for a role change: after member gets role r, the owners and admins still number at
// least the threshold.
func (o *OrgLog) adminsRemain(e *Entry, member ID, r OrgRole) error {
	if !o.isAdmin(member, e.Seq-1) {
		return nil
	}
	if adminOrOwner(r) {
		return nil
	}
	if o.adminCount(e.Seq-1) > o.thresholdAt(e.Seq-1) {
		return nil
	}
	return fail("OL-2", e.Seq, ErrMalformed)
}

func adminOrOwner(r OrgRole) bool {
	switch r {
	case OrgOwner, OrgAdmin:
		return true
	default:
		return false
	}
}

// adminCount returns the number of owners and admins after entry s.
func (o *OrgLog) adminCount(s uint64) uint64 {
	var n uint64
	for id := range o.members {
		if o.isAdmin(id, s) {
			n++
		}
	}
	return n
}

// thresholdAt returns the quorum threshold after entry s.
func (o *OrgLog) thresholdAt(s uint64) uint64 {
	t, _ := o.thresholds.at(s)
	return t
}

// Threshold returns the quorum threshold at Head (0 before the genesis).
func (o *OrgLog) Threshold() uint64 { return o.thresholdAt(o.Head().Seq) }

// Policy returns the policy at Head (nil before the genesis).
func (o *OrgLog) Policy() *Policy {
	p, _ := o.policies.at(o.Head().Seq)
	return p
}

// ---- Proposal relay (QU-5, 13 §2) ----

// Relay limits (13 QR-2).
const (
	// relayVersion is the format version of relay proposals and approvals (13 QR-2); entries have their own (EV-1).
	relayVersion = 1
	// MaxApprovalSize bounds an encoded approval before it is decoded.
	MaxApprovalSize = 16 << 10
)

// RelayProposal is a proposal as the relay stores it (13 QR-2).
type RelayProposal struct {
	V        uint64   `cbor:"v"`
	Proposal Proposal `cbor:"proposal"`
}

// Approval is one owner's or admin's quorum signature over a relayed proposal (13 QR-2, QU-1).
type Approval struct {
	V      uint64     `cbor:"v"`
	Signer Signer     `cbor:"signer"`
	Kid    crypto.Kid `cbor:"kid"`
	Sig    Sig        `cbor:"sig"`
}

// Encode returns the canonical encoding of the relay proposal of p.
func (p *Proposal) Encode() []byte { return mustMarshal(RelayProposal{V: relayVersion, Proposal: *p}) }

// DecodeProposal decodes a relay proposal strictly (size, canonical CBOR, version, log kind org). Whether it fits a
// log is decided by OrgLog.CheckProposal.
func DecodeProposal(b []byte) (*Proposal, error) {
	if len(b) > MaxEntrySize {
		return nil, fail("QR-4", 0, ErrMalformed)
	}
	var r RelayProposal
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, &RuleError{Rule: "QR-4", Err: ErrMalformed, Cause: err}
	}
	if r.V != relayVersion {
		return nil, fail("QR-4", 0, ErrUnsupportedVersion)
	}
	if r.Proposal.Log.Kind != KindOrg {
		return nil, fail("QR-4", 0, ErrMalformed)
	}
	return &r.Proposal, nil
}

// Approve returns the encoded approval of p by keys for signer element s.
func (p *Proposal) Approve(keys *crypto.AuthorityKeys, s Signer) []byte {
	sig := mustSign(keys, QuorumLabel, p.Message(s))
	return mustMarshal(Approval{V: relayVersion, Signer: s, Kid: keys.Kid(), Sig: Sig{S: sig}})
}

// DecodeApproval decodes an approval strictly (size, canonical CBOR, version, signature container).
func DecodeApproval(b []byte) (*Approval, error) {
	if len(b) > MaxApprovalSize {
		return nil, fail("QR-4", 0, ErrMalformed)
	}
	var a Approval
	if err := cbor.Unmarshal(b, &a); err != nil {
		return nil, &RuleError{Rule: "QR-4", Err: ErrMalformed, Cause: err}
	}
	if a.V != relayVersion {
		return nil, fail("QR-4", 0, ErrUnsupportedVersion)
	}
	return &a, nil
}

// unsigned returns the entry a proposal becomes, without signers and signatures (QR-6).
func (p *Proposal) unsigned() *Entry {
	h := p.Base.Hash
	return &Entry{EntryCore: EntryCore{V: p.V, G: p.G, Log: p.Log, Seq: p.Base.Seq + 1, Prev: &h, Time: p.Time,
		Type: p.Type, Body: p.Body, Proposal: &ProposalRef{ID: p.Proposal, Expiry: p.Expiry}}}
}

// Entry assembles the quorum entry of a proposal from approvals of distinct accounts (QR-6): signers sorted by
// account, signatures by kid. Whether it is valid is decided by OrgLog.Append.
func (p *Proposal) Entry(approvals []*Approval) *Entry {
	e := p.unsigned()
	for _, a := range approvals {
		e.Signers = append(e.Signers, a.Signer)
		e.Sigs = append(e.Sigs, SignerSig{Kid: a.Kid, Sig: a.Sig})
	}
	slices.SortFunc(e.Signers, func(a, b Signer) int { return compareID(a.Account, b.Account) })
	sortSigs(e.Sigs)
	return e
}

// CheckProposal checks a relayed proposal against the validated copy as if its entry were appended at the head,
// except for the signatures (13 QR-3, QR-4): the generation and format version (LV-1, EV-2), the log, base = the
// head (ErrChain: stale), a usable base (AN-1), text in NFC, an unused proposal id (QU-3), a quorum type and a body
// valid in the state (OL-1…OL-7).
func (o *OrgLog) CheckProposal(p *Proposal) error {
	e := p.unsigned()
	if err := checkGeneration(e.G, e.Seq); err != nil {
		return err
	}
	if err := o.link(e); err != nil {
		return err
	}
	if err := o.usableAt(p.Base); err != nil {
		return err
	}
	body, err := checkText(e)
	if err != nil {
		return err
	}
	if err := checkVersion(e, body); err != nil {
		return err
	}
	if o.proposals[p.Proposal] {
		return fail("QU-3", e.Seq, ErrMalformed)
	}
	op, err := o.decodeOp(e)
	if err != nil {
		return err
	}
	if !op.quorum {
		return fail("QU-1", e.Seq, ErrMalformed)
	}
	return nil
}

// CheckApproval checks one approval of a proposal that CheckProposal accepted (13 QR-4): the signer's ref resolves
// to an identity with the approval's kid (SR-2, SR-3), the signer is an owner or admin at base (QU-2) whose account
// log has the genesis kid of its membership (SR-5), and the quorum signature verifies (QU-1).
func (o *OrgLog) CheckApproval(p *Proposal, a *Approval) error {
	e := p.unsigned()
	r, err := o.signers.resolveOne(e, a.Signer)
	if err != nil {
		return err
	}
	if r.info.Bundle.Kid() != a.Kid {
		return fail("SR-2", e.Seq, ErrUnauthorised)
	}
	if !o.isAdmin(a.Signer.Account, p.Base.Seq) {
		return fail("QU-2", e.Seq, ErrUnauthorised)
	}
	if err := bound("SR-5", e.Seq, o.members[a.Signer.Account].Ref, r.acct); err != nil {
		return err
	}
	return verifyLabel(e, QuorumLabel, p.Message(a.Signer), SignerSig{Kid: a.Kid, Sig: a.Sig}, r.info.Bundle)
}

// ErrPolicy: the operation is forbidden by the org's policy (13 PO-6).
const ErrPolicy Error = "logs: forbidden by the org policy"

// daySeconds is the length of a day for the share-link lifetime cap.
const daySeconds = 24 * 3600

// CheckShareLink checks a share link from an item of an org vault against the policy (13 PO-6): not forbidden, a
// password when one is required, the lifetime (seconds) and the views within their caps. A request above a cap is
// refused, not shortened.
func (p *Policy) CheckShareLink(password bool, lifetime, views uint64) error {
	switch p.ShareLinks {
	case ShareLinksForbid:
		return fail("PO-6", 0, ErrPolicy)
	case ShareLinksPassword:
		if !password {
			return fail("PO-6", 0, ErrPolicy)
		}
	}
	if lifetime > p.ShareLinkMaxDays*daySeconds {
		return fail("PO-6", 0, ErrPolicy)
	}
	if views > p.ShareLinkMaxViews {
		return fail("PO-6", 0, ErrPolicy)
	}
	return nil
}

// DecodePolicy decodes and checks a set-policy body outside a log (PO-1…PO-4), for display and for building a new
// policy: ErrMalformed as in replay.
func DecodePolicy(body []byte) (*Policy, error) {
	var b SetPolicyBody
	if err := cbor.Unmarshal(body, &b); err != nil {
		return nil, &RuleError{Rule: "LV-3", Err: ErrMalformed, Cause: err}
	}
	return decodePolicy(0, &b)
}
