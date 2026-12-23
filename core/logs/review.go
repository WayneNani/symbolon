package logs

import (
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// What a client shows before it signs an org change (03 QU-4, 13 QR-3, QR-5): every quorum change decoded against the
// state at its base, and for a policy every setting with its value before and after. Both front ends show what this
// file returns; a change it cannot decode in full is an error, and such a change is not signed.

// PolicyOptional is the key of the setting that lists the keys older clients may ignore (13 PO-4).
const PolicyOptional = "optional"

// maxShownValue bounds the encoded value of an unknown setting that is shown in full; a longer one is shown as its
// length and hash.
const maxShownValue = 256

// PolicyValue is the value of a policy setting as text without control or formatting characters. Set is false when
// the policy does not have the setting (no IdP requirement, a key only the other policy has).
type PolicyValue struct {
	Set  bool
	Text string
}

// String returns the value for a line of text: none when it is not set, quotes for an empty text.
func (v PolicyValue) String() string {
	if !v.Set {
		return "none"
	}
	if v.Text == "" {
		return `""`
	}
	return v.Text
}

// PolicySetting is one setting of an org policy before and after a change (13 PO-1, PO-2). Members of a structured
// value have a setting each (idp.issuer). Known is false for a key this client does not know.
type PolicySetting struct {
	Key      string
	Known    bool
	Old, New PolicyValue
}

// Changed reports whether the change alters the setting.
func (s PolicySetting) Changed() bool { return s.Old != s.New }

// policyField is a row of the table of settings: its key and its value in a decoded policy.
type policyField struct {
	key   string
	value func(p *Policy) PolicyValue
}

// policyFields is the table of every setting a client knows, in the order it is shown. Every field of Policy and of
// its structured values has a row (TestPolicyFieldsComplete); Unknown is covered by the values of unknown keys.
var policyFields = []policyField{
	{PolicyShareLinks, func(p *Policy) PolicyValue { return textValue(p.ShareLinks) }},
	{PolicyShareLinkMaxDays, func(p *Policy) PolicyValue { return uintValue(p.ShareLinkMaxDays) }},
	{PolicyShareLinkMaxViews, func(p *Policy) PolicyValue { return uintValue(p.ShareLinkMaxViews) }},
	{PolicyMinClient, func(p *Policy) PolicyValue { return uintValue(p.MinClient) }},
	{PolicyDeviceStorage, func(p *Policy) PolicyValue { return textValue(p.DeviceStorage) }},
	{PolicySSHConfirm, func(p *Policy) PolicyValue { return boolValue(p.SSHConfirm) }},
	{PolicyBreachCheck, func(p *Policy) PolicyValue { return boolValue(p.BreachCheck) }},
	{PolicyExport, func(p *Policy) PolicyValue { return boolValue(p.Export) }},
	{PolicyAdminAccess, func(p *Policy) PolicyValue { return boolValue(p.AdminAccess) }},
	{PolicyIcons, func(p *Policy) PolicyValue { return textValue(p.Icons) }},
	{PolicyIdP + ".issuer", idpValue(func(v *IdPPolicy) PolicyValue { return textValue(v.Issuer) })},
	{PolicyIdP + ".client_id", idpValue(func(v *IdPPolicy) PolicyValue { return textValue(v.ClientID) })},
	{PolicyIdP + ".max_age", idpValue(func(v *IdPPolicy) PolicyValue { return uintValue(v.MaxAge) })},
	{PolicyIdP + ".group", idpValue(func(v *IdPPolicy) PolicyValue { return textValue(v.Group) })},
}

// idpValue returns the value of a member of the IdP requirement; it is not set without one.
func idpValue(member func(v *IdPPolicy) PolicyValue) func(p *Policy) PolicyValue {
	return func(p *Policy) PolicyValue {
		if p.IdP == nil {
			return PolicyValue{}
		}
		return member(p.IdP)
	}
}

func boolValue(b bool) PolicyValue { return PolicyValue{Set: true, Text: strconv.FormatBool(b)} }

func uintValue(n uint64) PolicyValue { return PolicyValue{Set: true, Text: strconv.FormatUint(n, 10)} }

// textValue shows a text of the policy, which its proposer chose: as it is if it cannot be mistaken for anything
// else, else quoted with escapes.
func textValue(s string) PolicyValue {
	if s == (PolicyValue{}).String() {
		return PolicyValue{Set: true, Text: strconv.Quote(s)}
	}
	return PolicyValue{Set: true, Text: Printable(s)}
}

// Printable returns a text of another party for display: unchanged if it is valid, every character is printable, none is
// a quote or a backslash and no space is at an end, else quoted with escapes, so that line breaks, terminal sequences and
// characters that reorder text show up as what they are.
func Printable(s string) string {
	if strings.TrimSpace(s) != s || !utf8.ValidString(s) {
		return strconv.Quote(s)
	}
	if strings.ContainsAny(s, `"\`) || strings.ContainsFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}

// PolicyKeys returns the keys of the settings every policy has, in the order they are shown.
func PolicyKeys() []string {
	out := make([]string, 0, len(policyFields)+1)
	for _, f := range policyFields {
		out = append(out, f.key)
	}
	return append(out, PolicyOptional)
}

// ComparePolicies returns every setting of two set-policy bodies with its value in from and in to, changed or not:
// the settings of the table, the keys of either body that this client does not know, and the keys marked optional. A
// key that is absent has its default (PO-1). A body that does not decode (PO-3, PO-4) is ErrMalformed.
func ComparePolicies(from, to *SetPolicyBody) ([]PolicySetting, error) {
	a, err := decodePolicy(0, from)
	if err != nil {
		return nil, err
	}
	b, err := decodePolicy(0, to)
	if err != nil {
		return nil, err
	}
	var out []PolicySetting
	for _, f := range policyFields {
		out = append(out, PolicySetting{Key: f.key, Known: true, Old: f.value(a), New: f.value(b)})
	}
	for _, k := range policyKeysOf(from, to) {
		if _, known := policyKeys[k]; !known {
			out = append(out, PolicySetting{Key: Printable(k), Old: rawValue(from.Policy[k]), New: rawValue(to.Policy[k])})
		}
	}
	return append(out, PolicySetting{Key: PolicyOptional, Known: true, Old: optionalValue(from), New: optionalValue(to)}), nil
}

// rawValue shows the encoded value of a key this client does not know: a truth value, a number or a quoted text as
// such, anything else as its encoding, a long one as its length and hash.
func rawValue(raw RawCBOR) PolicyValue {
	if raw == nil {
		return PolicyValue{}
	}
	if len(raw) > maxShownValue {
		return PolicyValue{Set: true, Text: strconv.Itoa(len(raw)) + " bytes, SHA-256 " + HashOf(raw).String()}
	}
	var v any
	_ = cbor.Unmarshal(raw, &v) // decodePolicy checked it
	switch x := v.(type) {
	case bool:
		return boolValue(x)
	case uint64:
		return uintValue(x)
	case string:
		return PolicyValue{Set: true, Text: strconv.Quote(x)}
	default:
		return PolicyValue{Set: true, Text: "CBOR " + hex.EncodeToString(raw)}
	}
}

// optionalValue lists the keys a body marks optional. icons counts as marked while the body leaves it out: its default
// is what every writer marks (PO-4).
func optionalValue(b *SetPolicyBody) PolicyValue {
	keys := slices.Clone(b.Optional)
	if _, ok := b.Policy[PolicyIcons]; !ok {
		keys = append(keys, PolicyIcons)
		slices.Sort(keys)
	}
	if len(keys) == 0 {
		return PolicyValue{}
	}
	for i, k := range keys {
		if strings.ContainsAny(k, ", ") {
			keys[i] = strconv.Quote(k)
			continue
		}
		keys[i] = Printable(k)
	}
	return PolicyValue{Set: true, Text: strings.Join(keys, ", ")}
}

// PolicySettings returns every setting of the policy at Head, as Old and as New.
func (o *OrgLog) PolicySettings() []PolicySetting {
	b := o.policyBodyAt(o.Head().Seq)
	out, _ := ComparePolicies(&b, &b) // validated by replay
	return out
}

// PolicyChange returns every setting of the policy at Head and of a new policy p that is to replace it.
func (o *OrgLog) PolicyChange(p *Policy) ([]PolicySetting, error) {
	from, to := o.policyBodyAt(o.Head().Seq), p.Body()
	return ComparePolicies(&from, &to)
}

// Review is a quorum change decoded for display (QU-4), with the state at its base. Only the members of its Type are
// set.
type Review struct {
	Type string
	// Member is the account of add-member, remove-member and set-role; OldRole and NewRole are its roles before and
	// after the change (OrgNone: no member).
	Member           ID
	OldRole, NewRole OrgRole
	// Genesis is the first key add-member binds the account to.
	Genesis crypto.Kid
	// OldThreshold and NewThreshold are the quorum threshold before and after set-threshold.
	OldThreshold, NewThreshold uint64
	// Settings are all settings of a set-policy.
	Settings []PolicySetting
	// Abandoned is the entry a resolve-fork abandons.
	Abandoned LogRef
}

// Review decodes the change of a proposal against the state at its base. An error means that the client cannot show
// what the proposal does and must not sign it: a base that is not in this copy (ErrFork, ErrRollback), a body that does
// not decode, or a type that needs no quorum or that this client does not know.
func (o *OrgLog) Review(p *Proposal) (Review, error) {
	if err := o.Contains(p.Base); err != nil {
		return Review{}, err
	}
	e, at := p.unsigned(), p.Base.Seq
	r := Review{Type: p.Type}
	var err error
	switch p.Type {
	case TypeSetRole:
		var b OrgSetRoleBody
		err = decodeBody(e, &b)
		r.Member, r.OldRole, r.NewRole = b.Member, o.roleAt(b.Member, at), b.Role
	case TypeRemoveMember:
		var b RemoveMemberBody
		err = decodeBody(e, &b)
		r.Member, r.OldRole = b.Member, o.roleAt(b.Member, at)
	case TypeAddMember:
		var b AddMemberBody
		err = decodeBody(e, &b)
		if err == nil && b.CACert != nil {
			err = fail("PN-5", e.Seq, ErrNotSupported)
		}
		r.Member, r.Genesis = b.Member.Account, b.Member.Genesis
		r.OldRole, r.NewRole = o.roleAt(r.Member, at), b.Role
	case TypeSetThreshold:
		var b SetThresholdBody
		err = decodeBody(e, &b)
		r.OldThreshold, r.NewThreshold = o.thresholdAt(at), b.Threshold
	case TypeSetPolicy:
		var b SetPolicyBody
		if err = decodeBody(e, &b); err == nil {
			before := o.policyBodyAt(at)
			r.Settings, err = ComparePolicies(&before, &b)
		}
	case TypeResolveFork:
		var b ResolveForkBody
		err = decodeBody(e, &b)
		r.Abandoned = b.Abandoned
	default:
		err = fail("QU-4", e.Seq, ErrNotSupported)
	}
	if err != nil {
		return Review{}, err
	}
	return r, nil
}
