package logs

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
)

// teamOrg: sharedOrg with carol promoted to admin (owners and admins alice, bob, carol) and threshold 2 (13 §1).
func teamOrg(t *testing.T) *world {
	w := sharedOrg(t)
	w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 2,
		"alice"))
	w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 2}, 3, "bob"))
	return w
}

func policyEntryBody(t *testing.T, kv map[string]any, optional ...string) SetPolicyBody {
	t.Helper()
	m := map[string]RawCBOR{}
	for k, v := range kv {
		b, err := cbor.Marshal(v)
		ok0(t, err)
		m[k] = b
	}
	if optional == nil {
		optional = []string{}
	}
	return SetPolicyBody{Policy: m, Optional: optional}
}

func TestTeamThreshold(t *testing.T) {
	w := teamOrg(t)
	if sharedOrg(t).org().Threshold() != 1 {
		t.Fatal("genesis threshold")
	}
	o := w.org()
	if o.Threshold() != 2 {
		t.Fatal("threshold", o.Threshold())
	}
	if (&OrgLog{}).Threshold() != 0 {
		t.Fatal("empty threshold")
	}
	if (&OrgLog{}).Policy() != nil {
		t.Fatal("empty policy")
	}
	dave := w.accts["dave"].id
	// QU-2: one signature is below the threshold; two distinct admins pass.
	one := w.quorum(TypeSetRole, OrgSetRoleBody{Member: dave, Role: OrgAdmin}, 9, "alice")
	wantRule(t, o.Append(one), ErrUnauthorised, "QU-2")
	two := w.quorum(TypeSetRole, OrgSetRoleBody{Member: dave, Role: OrgAdmin}, 9, "alice", "carol")
	ok0(t, o.Append(two))
	// Plain entries still need one owner or admin.
	w.entries = append(w.entries, two)
	w.add(TypeAnchor, AnchorBody{}, "dave")
	ok0(t, w.org().Pending())
}

func TestTeamThresholdRules(t *testing.T) {
	cases := []orgCase{
		{"OL-2_threshold_zero", func(w *world) *Entry {
			return w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 0}, 8, "alice", "bob")
		}, ErrMalformed, "OL-2"},
		{"OL-2_threshold_above_admins", func(w *world) *Entry {
			return w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 4}, 8, "alice", "bob")
		}, ErrMalformed, "OL-2"},
		{"OL-2_remove_admin_below_threshold", func(w *world) *Entry {
			w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 3}, 7, "alice", "bob"))
			return w.quorum(TypeRemoveMember, RemoveMemberBody{Member: w.accts["carol"].id}, 8, "alice", "bob", "carol")
		}, ErrMalformed, "OL-2"},
		{"OL-2_demote_admin_below_threshold", func(w *world) *Entry {
			w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 3}, 7, "alice", "bob"))
			return w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["bob"].id, Role: OrgMember}, 8, "alice", "bob",
				"carol")
		}, ErrMalformed, "OL-2"},
		{"QU-2_threshold_one_signature", func(w *world) *Entry {
			return w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 1}, 8, "alice")
		}, ErrUnauthorised, "QU-2"},
		{"QU-2_member_second_signature", func(w *world) *Entry {
			return w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 1}, 8, "alice", "dave")
		}, ErrUnauthorised, "QU-2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := teamOrg(t)
			bad := c.bad(w)
			o := w.org()
			n := o.Len()
			wantRule(t, o.Append(bad), c.err, c.rule)
			if o.Len() != n {
				t.Fatal("state changed")
			}
		})
	}
	// Above the threshold, admins may leave; promoting an admin to owner keeps the count.
	w := teamOrg(t)
	w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["bob"].id, Role: OrgOwner}, 7,
		"alice", "carol"))
	w.entries = append(w.entries, w.quorum(TypeRemoveMember, RemoveMemberBody{Member: w.accts["carol"].id}, 8, "alice",
		"bob"))
	o := w.org()
	if o.adminCount(o.Head().Seq) != 2 {
		t.Fatal("admins", o.adminCount(o.Head().Seq))
	}
	// An owner who becomes admin stays among the owners and admins.
	w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["alice"].id, Role: OrgAdmin}, 6,
		"alice", "bob"))
	o = w.org()
	// At the threshold, an admin can no longer be demoted or removed (MC/DC partner of adminsRemain).
	demote := w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["bob"].id, Role: OrgMember}, 9, "alice", "bob")
	wantRule(t, o.Append(demote), ErrMalformed, "OL-2")
	// Removing a plain member needs no quorum and is not limited by the threshold.
	w.add(TypeRemoveMember, RemoveMemberBody{Member: w.accts["dave"].id}, "alice")
	w.org()
}

func TestTeamPolicy(t *testing.T) {
	w := teamOrg(t)
	o := w.org()
	if p := o.Policy(); p.ShareLinks != ShareLinksAllow || !p.Export || !p.BreachCheck || p.AdminAccess ||
		p.MinClient != 1 || p.ShareLinkMaxDays != 30 || p.ShareLinkMaxViews != 100 || p.DeviceStorage != StorageAny ||
		p.SSHConfirm || p.Icons != IconsAllow || p.Supported() != nil {
		t.Fatalf("default %+v", p)
	}
	want := &Policy{ShareLinks: ShareLinksPassword, ShareLinkMaxDays: 3, ShareLinkMaxViews: 2, MinClient: 1,
		DeviceStorage: StorageHardware, SSHConfirm: true, BreachCheck: false, Export: false, AdminAccess: true,
		Icons: IconsForbid}
	if b := want.Body(); !reflect.DeepEqual(b.Optional, []string{PolicyIcons}) {
		t.Fatalf("optional %v: icons is the only key a writer lists (PO-4, 19 IC-4)", b.Optional)
	}
	set := w.quorum(TypeSetPolicy, want.Body(), 8, "alice", "bob")
	ok0(t, o.Append(set))
	got := o.Policy()
	if got.Unknown != nil {
		t.Fatal("unknown", got.Unknown)
	}
	got.Unknown = nil
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("policy %+v, want %+v", got, want)
	}
	// PO-1: a later set-policy replaces the whole policy (absent keys are defaults again).
	w.entries = append(w.entries, set)
	o.Policy()
	reset := w.quorum(TypeSetPolicy, policyEntryBody(t, map[string]any{PolicyExport: false}), 9, "bob", "carol")
	ok0(t, o.Append(reset))
	if p := o.Policy(); p.Export || p.ShareLinks != ShareLinksAllow || p.AdminAccess {
		t.Fatalf("replaced %+v", p)
	}
	// A plain set-policy (one admin, no proposal) is rejected (policy downgrade, OL-6).
	w.entries = append(w.entries, reset)
	plain := w.draft(TypeSetPolicy, DefaultPolicy().Body(), "alice")
	wantRule(t, w.org().Append(plain), ErrMalformed, "QU-1")
}

func TestTeamPolicyDecode(t *testing.T) {
	big := map[string]any{"z_unknown": 1}
	cases := []struct {
		name string
		kv   map[string]any
		opt  []string
		rule string
	}{
		{"share_links_type", map[string]any{PolicyShareLinks: 1}, nil, "PO-3"},
		{"share_links_value", map[string]any{PolicyShareLinks: "email"}, nil, "PO-3"},
		{"max_days_type", map[string]any{PolicyShareLinkMaxDays: "x"}, nil, "PO-3"},
		{"max_days_low", map[string]any{PolicyShareLinkMaxDays: 0}, nil, "PO-3"},
		{"max_days_high", map[string]any{PolicyShareLinkMaxDays: 31}, nil, "PO-3"},
		{"max_views_high", map[string]any{PolicyShareLinkMaxViews: 101}, nil, "PO-3"},
		{"min_client_zero", map[string]any{PolicyMinClient: 0}, nil, "PO-3"},
		{"storage_value", map[string]any{PolicyDeviceStorage: "tpm"}, nil, "PO-3"},
		{"ssh_type", map[string]any{PolicySSHConfirm: 1}, nil, "PO-3"},
		{"breach_type", map[string]any{PolicyBreachCheck: "no"}, nil, "PO-3"},
		{"export_type", map[string]any{PolicyExport: 0}, nil, "PO-3"},
		{"admin_type", map[string]any{PolicyAdminAccess: nil}, nil, "PO-3"},
		{"icons_type", map[string]any{PolicyIcons: true}, nil, "PO-3"},
		{"icons_value", map[string]any{PolicyIcons: "ask"}, nil, "PO-3"},
		{"icons_value_optional", map[string]any{PolicyIcons: "ask"}, []string{PolicyIcons}, "PO-3"},
		{"idp_type", map[string]any{PolicyIdP: "https://idp.example.org"}, nil, "PO-3"},
		{"idp_missing_group", map[string]any{PolicyIdP: map[string]any{"issuer": testIdP.Issuer,
			"client_id": testIdP.ClientID, "max_age": testIdP.MaxAge}}, nil, "PO-3"},
		{"idp_extra_member", map[string]any{PolicyIdP: map[string]any{"issuer": testIdP.Issuer,
			"client_id": testIdP.ClientID, "max_age": testIdP.MaxAge, "group": "", "scope": "openid"}}, nil, "PO-3"},
		{"idp_http_issuer", map[string]any{PolicyIdP: idpWith(func(v *IdPPolicy) { v.Issuer = "http://idp.example.org" })}, nil, "PO-3"},
		{"idp_empty_client", map[string]any{PolicyIdP: idpWith(func(v *IdPPolicy) { v.ClientID = "" })}, nil, "PO-3"},
		{"idp_max_age_low", map[string]any{PolicyIdP: idpWith(func(v *IdPPolicy) { v.MaxAge = 3599 })}, nil, "PO-3"},
		{"idp_max_age_high", map[string]any{PolicyIdP: idpWith(func(v *IdPPolicy) { v.MaxAge = 604801 })}, nil, "PO-3"},
		{"idp_group_control", map[string]any{PolicyIdP: idpWith(func(v *IdPPolicy) { v.Group = "a\tb" })}, nil, "PO-3"},
		{"idp_optional_still_strict", map[string]any{PolicyIdP: 1}, []string{PolicyIdP}, "PO-3"},
		{"optional_unsorted", map[string]any{"a": 1, "b": 2}, []string{"b", "a"}, "PO-4"},
		{"optional_duplicate", map[string]any{"a": 1}, []string{"a", "a"}, "PO-4"},
		{"optional_missing_key", big, []string{"a"}, "PO-4"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := teamOrg(t)
			o := w.org()
			e := w.quorum(TypeSetPolicy, policyEntryBody(t, c.kv, c.opt...), 8, "alice", "bob")
			wantRule(t, o.Append(e), ErrMalformed, c.rule)
		})
	}
	t.Run("nil_policy", func(t *testing.T) {
		_, err := decodePolicy(3, &SetPolicyBody{Optional: []string{}})
		wantRule(t, err, ErrMalformed, "LV-3")
	})
	t.Run("nil_optional", func(t *testing.T) {
		_, err := decodePolicy(3, &SetPolicyBody{Policy: map[string]RawCBOR{}})
		wantRule(t, err, ErrMalformed, "LV-3")
	})
	t.Run("unknown_not_canonical", func(t *testing.T) {
		_, err := decodePolicy(3, &SetPolicyBody{Policy: map[string]RawCBOR{"x": {0x18, 0x01}}, Optional: []string{}})
		wantRule(t, err, ErrMalformed, "PO-3")
	})
	t.Run("bounds", func(t *testing.T) {
		b := policyEntryBody(t, map[string]any{PolicyShareLinkMaxDays: 1, PolicyShareLinkMaxViews: 100,
			PolicyMinClient: ^uint64(0)})
		p, err := decodePolicy(3, &b)
		ok0(t, err)
		if p.ShareLinkMaxDays != 1 || p.ShareLinkMaxViews != 100 || p.MinClient != ^uint64(0) {
			t.Fatalf("%+v", p)
		}
		wantRule(t, p.Supported(), ErrUnsupportedPolicy, "PO-5")
	})
}

// testIdP is a valid value of the policy key idp (spec/24 IP-4).
var testIdP = IdPPolicy{Issuer: "https://idp.example.org/realms/team", ClientID: "symbolon", MaxAge: 43200, Group: "team"}

func idpWith(f func(*IdPPolicy)) IdPPolicy {
	v := testIdP
	f(&v)
	return v
}

// TestTeamPolicyIdP: the key idp (spec/24 IP-4, IP-4a) round-trips through Body, is absent by default, is written
// only when set and is never optional; its bounds are inclusive.
func TestTeamPolicyIdP(t *testing.T) {
	if DefaultPolicy().IdP != nil {
		t.Fatal("idp set by default")
	}
	if _, ok := DefaultPolicy().Body().Policy[PolicyIdP]; ok {
		t.Fatal("idp written without a requirement")
	}
	p := DefaultPolicy()
	v := idpWith(func(v *IdPPolicy) { v.Group = ""; v.MaxAge = 604800 })
	p.IdP = &v
	b := p.Body()
	if slices.Contains(b.Optional, PolicyIdP) {
		t.Fatal("idp listed as optional")
	}
	w := teamOrg(t)
	o := w.org()
	ok0(t, o.Append(w.quorum(TypeSetPolicy, b, 8, "alice", "bob")))
	got := o.Policy()
	if got.IdP == nil || *got.IdP != v {
		t.Fatalf("%+v", got.IdP)
	}
	ok0(t, got.Supported())
	low := idpWith(func(v *IdPPolicy) { v.MaxAge = 3600 })
	ok0(t, low.Check())
}

// TestRule_PO_UnknownPolicy at the log level (13 PO-4, PO-5): an unknown key keeps the log valid and makes the
// policy unsupported unless it is optional; min_client above PolicyLevel likewise.
func TestTeamPolicyUnknown(t *testing.T) {
	w := teamOrg(t)
	o := w.org()
	e := w.quorum(TypeSetPolicy, policyEntryBody(t, map[string]any{"require_idp": true, "zz": 1, PolicyExport: false}),
		8, "alice", "bob")
	ok0(t, o.Append(e))
	p := o.Policy()
	if !slices.Equal(p.Unknown, []string{"require_idp", "zz"}) || p.Export {
		t.Fatalf("%+v", p)
	}
	wantRule(t, p.Supported(), ErrUnsupportedPolicy, "PO-4")
	w.entries = append(w.entries, e)
	many := map[string]any{}
	for _, k := range []string{"u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8"} {
		many[k] = k
	}
	w2 := teamOrg(t)
	o2 := w2.org()
	ok0(t, o2.Append(w2.quorum(TypeSetPolicy, policyEntryBody(t, many), 8, "alice", "bob")))
	if !slices.Equal(o2.Policy().Unknown, []string{"u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8"}) {
		t.Fatal("unknown keys not sorted", o2.Policy().Unknown)
	}
	opt := w.quorum(TypeSetPolicy, policyEntryBody(t, map[string]any{"hint": "x", "hint2": 2, PolicyMinClient: 1},
		"hint", "hint2"), 9, "alice", "bob")
	ok0(t, o.Append(opt))
	ok0(t, o.Policy().Supported())
	w.entries = append(w.entries, opt)
	lvl := w.quorum(TypeSetPolicy, policyEntryBody(t, map[string]any{PolicyMinClient: PolicyLevel + 1}), 10, "alice",
		"bob")
	ok0(t, o.Append(lvl))
	wantRule(t, o.Policy().Supported(), ErrUnsupportedPolicy, "PO-5")
	// A level up to this client's is supported (only the client level bounds it, PO-5).
	ok0(t, (&Policy{MinClient: 0}).Supported())
	ok0(t, (&Policy{MinClient: PolicyLevel}).Supported())
}

// proposalAt builds a relay proposal at the head of the world's log.
func proposalAt(w *world, typ string, body any, pid byte) *Proposal {
	w.t.Helper()
	b, err := cbor.Marshal(body)
	ok0(w.t, err)
	last := w.entries[len(w.entries)-1]
	return NewProposal(w.log, typ, b, last.Ref(), ID{pid}, 1000, 500)
}

func (w *world) approval(p *Proposal, name string) *Approval {
	w.t.Helper()
	a := w.accts[name]
	ap, err := DecodeApproval(p.Approve(a.identity(), Signer{Account: a.id, Ref: a.head()}))
	ok0(w.t, err)
	return ap
}

func TestTeamRelay(t *testing.T) {
	w := teamOrg(t)
	o := w.org()
	p := proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: w.accts["dave"].id, Role: OrgAdmin}, 9)
	ok0(t, o.CheckProposal(p))
	// Relay encoding round trip.
	q, err := DecodeProposal(p.Encode())
	ok0(t, err)
	if !bytes.Equal(q.Encode(), p.Encode()) {
		t.Fatal("round trip")
	}
	a, c := w.approval(p, "alice"), w.approval(p, "carol")
	ok0(t, o.CheckApproval(p, a))
	ok0(t, o.CheckApproval(p, c))
	// One approval is not enough; two in any order are (QR-6).
	wantRule(t, o.Append(p.Entry([]*Approval{a})), ErrUnauthorised, "QU-2")
	e := p.Entry([]*Approval{c, a})
	if e.Time != 500 || e.Seq != p.Base.Seq+1 || *e.Prev != p.Base.Hash || e.Proposal.Expiry != 1000 {
		t.Fatal("assembled entry", e)
	}
	ok0(t, o.Append(e))
	if r, _ := o.RoleAt(w.accts["dave"].id, o.Head()); r != OrgAdmin {
		t.Fatal("not applied")
	}
	// The applied proposal is stale now (QR-4), and its id is used (QU-3).
	wantRule(t, o.CheckProposal(p), ErrChain, "LV-2")
	w.entries = append(w.entries, e)
	again := proposalAt(w, TypeSetThreshold, SetThresholdBody{Threshold: 3}, 9)
	wantRule(t, o.CheckProposal(again), ErrMalformed, "QU-3")
	// QU-1: the server varies the time of an assembled entry; every quorum signature breaks.
	varied := p.Entry([]*Approval{a, c})
	varied.Time = 501
	wantRule(t, w.orgUpTo(len(w.entries)-1).Append(varied), ErrSignature, "LV-5")
}

// orgUpTo replays the first n entries.
func (w *world) orgUpTo(n int) *OrgLog {
	w.t.Helper()
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries[:n])
	ok0(w.t, err)
	return o
}

func TestTeamCheckProposal(t *testing.T) {
	dave := func(w *world) ID { return w.accts["dave"].id }
	cases := []struct {
		name string
		mk   func(w *world) *Proposal
		err  error
		rule string
	}{
		{"LV-1_other_log", func(w *world) *Proposal {
			p := proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: dave(w), Role: OrgAdmin}, 9)
			p.Log.ID = ID{0xee}
			return p
		}, ErrMalformed, "LV-1"},
		{"LV-2_old_base", func(w *world) *Proposal {
			p := proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: dave(w), Role: OrgAdmin}, 9)
			p.Base = w.entries[2].Ref()
			return p
		}, ErrChain, "LV-2"},
		{"LV-2_other_hash", func(w *world) *Proposal {
			p := proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: dave(w), Role: OrgAdmin}, 9)
			p.Base.Hash = Hash{1}
			return p
		}, ErrChain, "LV-2"},
		{"LV-7_text", func(w *world) *Proposal {
			return proposalAt(w, TypeSetPolicy, policyEntryBody(w.t, map[string]any{"é": 1}), 9)
		}, ErrMalformed, "LV-7"},
		{"QU-3_used_id", func(w *world) *Proposal {
			return proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: dave(w), Role: OrgAdmin}, 3)
		}, ErrMalformed, "QU-3"},
		{"OL-3_state", func(w *world) *Proposal {
			return proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: w.accts["eve"].id, Role: OrgAdmin}, 9)
		}, ErrMalformed, "OL-3"},
		{"QU-1_plain_type", func(w *world) *Proposal {
			return proposalAt(w, TypeAnchor, AnchorBody{}, 9)
		}, ErrMalformed, "QU-1"},
		{"LV-1_generation", func(w *world) *Proposal {
			p := proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: dave(w), Role: OrgAdmin}, 9)
			p.G = 9
			return p
		}, ErrUnsupportedVersion, "LV-1"},
		{"LV-1_version", func(w *world) *Proposal {
			p := proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: dave(w), Role: OrgAdmin}, 9)
			p.V = Version + 1
			return p
		}, ErrUnsupportedVersion, "LV-1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := teamOrg(t)
			wantRule(t, w.org().CheckProposal(c.mk(w)), c.err, c.rule)
		})
	}
	t.Run("AN-1_base_not_usable", func(t *testing.T) {
		w := teamOrg(t)
		pre := w.rotateAccount("bob")
		w.entries = append(w.entries, w.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, pre))
		o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
		wantRule(t, err, ErrAnchorPending, "AN-1")
		p := proposalAt(w, TypeSetThreshold, SetThresholdBody{Threshold: 1}, 9)
		wantRule(t, o.CheckProposal(p), ErrAnchorPending, "AN-1")
	})
}

func TestTeamCheckApproval(t *testing.T) {
	setup := func(t *testing.T) (*world, *OrgLog, *Proposal) {
		w := teamOrg(t)
		p := proposalAt(w, TypeSetThreshold, SetThresholdBody{Threshold: 1}, 9)
		return w, w.org(), p
	}
	t.Run("SR-2_unknown_account", func(t *testing.T) {
		w, o, p := setup(t)
		a := w.approval(p, "alice")
		a.Signer.Account = ID{0xdd}
		wantRule(t, o.CheckApproval(p, a), ErrUnauthorised, "SR-2")
	})
	t.Run("SR-2_kid", func(t *testing.T) {
		w, o, p := setup(t)
		a := w.approval(p, "alice")
		a.Kid = w.accts["bob"].identity().Kid()
		wantRule(t, o.CheckApproval(p, a), ErrUnauthorised, "SR-2")
	})
	t.Run("QU-2_member", func(t *testing.T) {
		w, o, p := setup(t)
		wantRule(t, o.CheckApproval(p, w.approval(p, "dave")), ErrUnauthorised, "QU-2")
	})
	t.Run("SR-5_forged_admin", func(t *testing.T) {
		w, o, p := setup(t)
		w.forge("bob", 900)
		o.signers.res = w.dir
		wantRule(t, o.CheckApproval(p, w.approval(p, "bob")), ErrUnauthorised, "SR-5")
	})
	t.Run("LV-5_other_proposal", func(t *testing.T) {
		w, o, p := setup(t)
		other := *p
		other.Proposal = ID{0x42}
		wantRule(t, o.CheckApproval(p, w.approval(&other, "alice")), ErrSignature, "LV-5")
	})
	t.Run("LV-5_other_time", func(t *testing.T) {
		w, o, p := setup(t)
		other := *p
		other.Time++
		wantRule(t, o.CheckApproval(p, w.approval(&other, "alice")), ErrSignature, "LV-5")
	})
}

func TestTeamRelayDecode(t *testing.T) {
	w := teamOrg(t)
	p := proposalAt(w, TypeSetThreshold, SetThresholdBody{Threshold: 1}, 9)
	enc := func(v any) []byte {
		b, err := cbor.Marshal(v)
		ok0(t, err)
		return b
	}
	_, err := DecodeProposal(make([]byte, MaxEntrySize+1))
	wantRule(t, err, ErrMalformed, "QR-4")
	noCause(t, err)
	over := make([]byte, MaxEntrySize+1)
	if n := testing.AllocsPerRun(5, func() { _, _ = DecodeProposal(over) }); n > 1 {
		t.Fatal("allocations", n)
	}
	_, err = DecodeProposal([]byte{0xff})
	wantRule(t, err, ErrMalformed, "QR-4")
	_, err = DecodeProposal(enc(RelayProposal{V: 2, Proposal: *p}))
	wantRule(t, err, ErrUnsupportedVersion, "QR-4")
	// A body with a duplicate key or not in canonical form is refused, although the body is kept as raw bytes
	// (01 EN-1 at every depth; review note R1-4 of 2026-12-21).
	for _, body := range []RawCBOR{{0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02}, {0xa1, 0x61, 0x61, 0x18, 0x01}} {
		bp := *p
		bp.Body = body
		_, err = DecodeProposal(enc(RelayProposal{V: 1, Proposal: bp}))
		wantRule(t, err, ErrMalformed, "QR-4")
	}
	vp := *p
	vp.Log.Kind = KindVault
	_, err = DecodeProposal(enc(RelayProposal{V: 1, Proposal: vp}))
	wantRule(t, err, ErrMalformed, "QR-4")
	// An encoding of exactly the limit reaches the decoder.
	_, err = DecodeProposal(bytes.Repeat([]byte{0xff}, MaxEntrySize))
	wantRule(t, err, ErrMalformed, "QR-4")
	hasCause(t, err)

	a := w.approval(p, "alice")
	_, err = DecodeApproval(make([]byte, MaxApprovalSize+1))
	wantRule(t, err, ErrMalformed, "QR-4")
	noCause(t, err)
	_, err = DecodeApproval(bytes.Repeat([]byte{0xff}, MaxApprovalSize))
	wantRule(t, err, ErrMalformed, "QR-4")
	hasCause(t, err)
	b := *a
	b.V = 2
	_, err = DecodeApproval(enc(b))
	wantRule(t, err, ErrUnsupportedVersion, "QR-4")
}

// noCause: the error came from a size or schema check, not from the decoder.
func noCause(t *testing.T, err error) {
	t.Helper()
	var re *RuleError
	if !errors.As(err, &re) || re.Cause != nil {
		t.Fatalf("want an error without cause: %v", err)
	}
}

// hasCause: the error came from the decoder (the input reached it).
func hasCause(t *testing.T, err error) {
	t.Helper()
	var re *RuleError
	if !errors.As(err, &re) || re.Cause == nil {
		t.Fatalf("want a decoder error: %v", err)
	}
}

// TestTeamBodyDecodeErrors: a body that fails to decode is rejected with the decoder's error, also when it carries
// valid fields next to an unknown one.
func TestTeamBodyDecodeErrors(t *testing.T) {
	for _, c := range []struct {
		typ  string
		body any
	}{
		{TypeSetThreshold, map[string]any{"threshold": 1, "x": 1}},
		{TypeSetPolicy, map[string]any{"policy": map[string]any{}, "optional": []string{}, "x": 1}},
	} {
		w := teamOrg(t)
		err := w.org().Append(w.quorum(c.typ, c.body, 8, "alice", "bob"))
		wantRule(t, err, ErrMalformed, "LV-3")
		hasCause(t, err)
	}
}

func TestPolicyCheckShareLink(t *testing.T) {
	p := DefaultPolicy()
	ok0(t, p.CheckShareLink(false, 60, 1)) // below both caps
	ok0(t, p.CheckShareLink(false, 30*daySeconds, 100))
	wantRule(t, p.CheckShareLink(false, 30*daySeconds+1, 1), ErrPolicy, "PO-6")
	wantRule(t, p.CheckShareLink(false, 60, 101), ErrPolicy, "PO-6")
	p.ShareLinks, p.ShareLinkMaxDays, p.ShareLinkMaxViews = ShareLinksPassword, 2, 3
	wantRule(t, p.CheckShareLink(false, 60, 1), ErrPolicy, "PO-6")
	ok0(t, p.CheckShareLink(true, 2*daySeconds, 3))
	wantRule(t, p.CheckShareLink(true, 2*daySeconds+1, 3), ErrPolicy, "PO-6")
	wantRule(t, p.CheckShareLink(true, 60, 4), ErrPolicy, "PO-6")
	p.ShareLinks = ShareLinksForbid
	wantRule(t, p.CheckShareLink(true, 60, 1), ErrPolicy, "PO-6")
}

func TestDecodePolicy(t *testing.T) {
	want := DefaultPolicy()
	want.AdminAccess = true
	got, err := DecodePolicy(mustMarshal(want.Body()))
	ok0(t, err)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	_, err = DecodePolicy(mustMarshal(map[string]any{"policy": map[string]any{}, "optional": nil}))
	wantRule(t, err, ErrMalformed, "LV-3")
	noCause(t, err)
	_, err = DecodePolicy([]byte{0xff})
	wantRule(t, err, ErrMalformed, "LV-3")
	hasCause(t, err)
}

// TestRule_QR8_ProposalCoversVersion (03 §8, QU-1, 13 QR-8): the quorum signatures cover the entry's format version
// and generation. The server cannot turn one set of approvals into two valid entries that differ only in v (or g),
// which would show the members a fork with identical content and signers. Regression of review finding S3
// (2026-12-21).
func TestRule_QR8_ProposalCoversVersion(t *testing.T) {
	w := teamOrg(t)
	e := w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["dave"].id, Role: OrgAdmin}, 9, "alice", "carol")
	if p := ProposalOf(e); p.V != e.V || p.G != e.G {
		t.Fatal("proposal of the entry", p.V, p.G)
	}
	ok0(t, w.org().Append(e))
	v2 := *e
	v2.V = 2
	wantRule(t, w.org().Append(&v2), ErrSignature, "LV-5")
	p := ProposalOf(e)
	q := ProposalOf(&v2)
	if bytes.Equal(p.Message(e.Signers[0]), q.Message(e.Signers[0])) {
		t.Fatal("v is not part of the signed message")
	}
	g := p
	g.G = 2
	if bytes.Equal(p.Message(e.Signers[0]), g.Message(e.Signers[0])) {
		t.Fatal("g is not part of the signed message")
	}
}
