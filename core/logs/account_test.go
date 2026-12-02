package logs

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/text"
)

// badBody is a body with an unknown key; every type rejects it (EN-2).
var badBody = map[string]int{"unknown": 1}

func boolp(b bool) *bool    { return &b }
func u64p(v uint64) *uint64 { return &v }
func hashp(h Hash) *Hash    { return &h }
func idp(i ID) *ID          { return &i }

// recordCase mutates an authority record for the AU-1 table.
type recordCase struct {
	name string
	kind AuthorityKind
	mut  func(r *AuthorityRecord)
}

var recordCases = []recordCase{
	{"device_bind", AuthorityDevice, func(r *AuthorityRecord) { r.Bind = hashp(Hash{1}) }},
	{"device_credential", AuthorityDevice, func(r *AuthorityRecord) { r.CredentialID = []byte{1} }},
	{"device_synced", AuthorityDevice, func(r *AuthorityRecord) { r.Synced = boolp(false) }},
	{"device_storage", AuthorityDevice, func(r *AuthorityRecord) { r.Storage = "cloud" }},
	{"device_set", AuthorityDevice, func(r *AuthorityRecord) { r.Set = idp(ID{1}) }},
	{"device_index", AuthorityDevice, func(r *AuthorityRecord) { r.Index = u64p(1) }},
	{"passkey_no_bind", AuthorityPasskey, func(r *AuthorityRecord) { r.Bind = nil }},
	{"passkey_no_credential", AuthorityPasskey, func(r *AuthorityRecord) { r.CredentialID = nil }},
	{"passkey_long_credential", AuthorityPasskey, func(r *AuthorityRecord) { r.CredentialID = make([]byte, 1024) }},
	{"passkey_no_synced", AuthorityPasskey, func(r *AuthorityRecord) { r.Synced = nil }},
	{"passkey_storage", AuthorityPasskey, func(r *AuthorityRecord) { r.Storage = StorageHardware }},
	{"passkey_set", AuthorityPasskey, func(r *AuthorityRecord) { r.Set = idp(ID{1}) }},
	{"passkey_index", AuthorityPasskey, func(r *AuthorityRecord) { r.Index = u64p(1) }},
	{"recovery_no_bind", AuthorityRecovery, func(r *AuthorityRecord) { r.Bind = nil }},
	{"recovery_credential", AuthorityRecovery, func(r *AuthorityRecord) { r.CredentialID = []byte{1} }},
	{"recovery_synced", AuthorityRecovery, func(r *AuthorityRecord) { r.Synced = boolp(true) }},
	{"recovery_storage", AuthorityRecovery, func(r *AuthorityRecord) { r.Storage = StorageHardware }},
	{"recovery_no_set", AuthorityRecovery, func(r *AuthorityRecord) { r.Set = nil }},
	{"recovery_no_index", AuthorityRecovery, func(r *AuthorityRecord) { r.Index = nil }},
	{"recovery_index_8", AuthorityRecovery, func(r *AuthorityRecord) { r.Index = u64p(8) }},
	{"recovery_emergency", AuthorityRecovery, func(r *AuthorityRecord) { r.Emergency = &EmergencyParams{} }},
	{"device_emergency", AuthorityDevice, func(r *AuthorityRecord) { r.Emergency = &EmergencyParams{} }},
	{"passkey_emergency", AuthorityPasskey, func(r *AuthorityRecord) { r.Emergency = &EmergencyParams{} }},
	{"emergency_no_bind", AuthorityEmergency, func(r *AuthorityRecord) { r.Bind = nil }},
	{"emergency_credential", AuthorityEmergency, func(r *AuthorityRecord) { r.CredentialID = []byte{1} }},
	{"emergency_synced", AuthorityEmergency, func(r *AuthorityRecord) { r.Synced = boolp(true) }},
	{"emergency_storage", AuthorityEmergency, func(r *AuthorityRecord) { r.Storage = StorageHardware }},
	{"emergency_set", AuthorityEmergency, func(r *AuthorityRecord) { r.Set = idp(ID{1}) }},
	{"emergency_index", AuthorityEmergency, func(r *AuthorityRecord) { r.Index = u64p(1) }},
	{"emergency_no_params", AuthorityEmergency, func(r *AuthorityRecord) { r.Emergency = nil }},
	{"unknown_kind", AuthorityKind("hsm"), func(r *AuthorityRecord) {}},
	{"name_short", AuthorityDevice, func(r *AuthorityRecord) { r.Name = []byte{1} }},
	{"name_long", AuthorityDevice, func(r *AuthorityRecord) { r.Name = make([]byte, MaxNameCiphertext+1) }},
}

func TestRule_AU1_RecordShape(t *testing.T) {
	for _, c := range recordCases {
		t.Run(c.name, func(t *testing.T) {
			a := newAcct(t, 10)
			r := a.newAuthority("x", c.kind)
			if c.kind == "hsm" {
				r = a.newAuthority("x", AuthorityDevice)
				r.Kind = c.kind
			}
			c.mut(&r)
			l := a.replay()
			err := l.Append(a.next(TypeAddAuthority, AddAuthorityBody{Authority: r}).Sign(a.keys["d0"]))
			wantRule(t, err, ErrMalformed, "AU-1")
			if l.Len() != 1 {
				t.Fatal("state changed")
			}
		})
	}
}

// accountCase is one rule violation of the account log.
type accountCase struct {
	name string
	bad  func(a *acct) *Entry // builds the offending entry after optional setup on a
	err  error
	rule string
}

func accountCases() []accountCase {
	return []accountCase{
		{"LV-1_other_log", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			e.Log.ID = ID{9}
			return e.Sign(a.keys["d0"])
		}, ErrMalformed, "LV-1"},
		{"LV-2_seq", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			e.Seq = 5
			return e.Sign(a.keys["d0"])
		}, ErrChain, "LV-2"},
		{"LV-2_prev_null", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			e.Prev = nil
			return e.Sign(a.keys["d0"])
		}, ErrChain, "LV-2"},
		{"LV-2_prev_hash", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			e.Prev = hashp(Hash{7})
			return e.Sign(a.keys["d0"])
		}, ErrChain, "LV-2"},
		{"LV-3_signers", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			e.Signers = []Signer{{Account: a.id}}
			return e.Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_org_ref", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			e.OrgRef = &LogRef{}
			return e.Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_proposal", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			e.Proposal = &ProposalRef{}
			return e.Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_unknown_type", func(a *acct) *Entry {
			return a.next("grant", AnchorBody{}).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_genesis_again", func(a *acct) *Entry {
			return a.next(TypeGenesis, a.genesisBody(a.deviceRecord("d0"))).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_add_body", func(a *acct) *Entry {
			return a.next(TypeAddAuthority, badBody).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_remove_body", func(a *acct) *Entry {
			return a.next(TypeRemoveAuthority, badBody).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_rotate_body", func(a *acct) *Entry {
			return a.next(TypeRotate, badBody).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_rotate_reason", func(a *acct) *Entry {
			b, nid := a.rotateBody("bored")
			return a.next(TypeRotate, b).Sign(a.keys["d0"], nid)
		}, ErrMalformed, "LV-3"},
		{"LV-3_min_version_body", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, badBody).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_add_credential_body", func(a *acct) *Entry {
			return a.next(TypeAddCredential, badBody).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_remove_credential_body", func(a *acct) *Entry {
			return a.next(TypeRemoveCredential, badBody).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_resolve_fork_body", func(a *acct) *Entry {
			return a.next(TypeResolveFork, badBody).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_bad_bundle", func(a *acct) *Entry {
			e := a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("x", AuthorityDevice)})
			e.Body = bytes.Replace(e.Body, a.keys["x"].Bundle().Ed25519PublicKey(), make([]byte, 32), 1)
			return e.Sign(a.keys["d0"])
		}, crypto.ErrPublicKey, "LV-3"},
		{"LV-7_type", func(a *acct) *Entry { // "n" + U+0301 composes to U+0144: not NFC
			return a.next("set-min-version\u0301", SetMinVersionBody{MinVersion: 2}).Sign(a.keys["d0"])
		}, text.ErrNotNFC, "LV-7"},
		{"LV-7_body_value", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, map[string]any{"min_version": "e\u0301"}).Sign(a.keys["d0"])
		}, text.ErrNotNFC, "LV-7"},
		{"LV-7_body_key", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, map[string]any{"e\u0301": uint64(2)}).Sign(a.keys["d0"])
		}, text.ErrNotNFC, "LV-7"},
		{"LV-7_body_array", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, map[string]any{"a": []any{"ok", uint64(1), "e\u0301"}}).Sign(a.keys["d0"])
		}, text.ErrNotNFC, "LV-7"},
		{"LV-3_body_not_canonical", func(a *acct) *Entry { // 23 in two bytes: well-formed, not canonical
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			e.Body = RawCBOR{0x18, 0x17}
			return e.Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-4_no_sigs", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
		}, ErrUnauthorised, "LV-4"},
		{"LV-4_unsorted", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(a.keys["d0"], a.keys["d1"])
			return e.WithSigs([]SignerSig{e.Sigs[1], e.Sigs[0]})
		}, ErrUnauthorised, "LV-4"},
		{"LV-4_duplicate", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(a.keys["d0"])
			return e.WithSigs([]SignerSig{e.Sigs[0], e.Sigs[0]})
		}, ErrUnauthorised, "LV-4"},
		{"LV-5_bad_signature", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			other := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 3}).Sign(a.keys["d0"])
			return e.WithSigs(other.Sigs)
		}, ErrSignature, "LV-5"},
		{"LV-5_nil_signature", func(a *acct) *Entry {
			e := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2})
			return e.WithSigs([]SignerSig{{Kid: a.keys["d0"].Kid()}})
		}, ErrSignature, "LV-5"},
		{"LV-5_rotate_identity_signature", func(a *acct) *Entry {
			b, nid := a.rotateBody(ReasonScheduled)
			e := a.next(TypeRotate, b)
			good := e.Sign(a.keys["d0"])
			forged := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(nid)
			return e.WithSigs(append(good.Sigs, forged.Sigs...)).sorted()
		}, ErrSignature, "LV-5"},
		{"LV-5_rotate_device_signature", func(a *acct) *Entry {
			b, nid := a.rotateBody(ReasonScheduled)
			e := a.next(TypeRotate, b)
			good := e.Sign(nid)
			forged := a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(a.keys["d0"])
			return e.WithSigs(append(good.Sigs, forged.Sigs...)).sorted()
		}, ErrSignature, "LV-5"},
		{"LV-6_two_signers", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			return a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(a.keys["d0"], a.keys["d1"])
		}, ErrUnauthorised, "LV-6"},
		{"LV-6_remove_self", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			return a.next(TypeRemoveAuthority, RemoveAuthorityBody{Authority: a.ids["d1"]}).Sign(a.keys["d1"])
		}, ErrUnauthorised, "LV-6"},
		{"LV-6_rotate_one_sig", func(a *acct) *Entry {
			b, _ := a.rotateBody(ReasonScheduled)
			return a.next(TypeRotate, b).Sign(a.keys["d0"])
		}, ErrUnauthorised, "LV-6"},
		{"LV-6_rotate_without_identity", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			b, _ := a.rotateBody(ReasonScheduled)
			return a.next(TypeRotate, b).Sign(a.keys["d0"], a.keys["d1"])
		}, ErrUnauthorised, "LV-6"},
		{"LV-6_rotate_by_passkey", func(a *acct) *Entry {
			a.addAuthority("p1", AuthorityPasskey, "d0")
			b, nid := a.rotateBody(ReasonScheduled)
			return a.next(TypeRotate, b).Sign(a.keys["p1"], nid)
		}, ErrUnauthorised, "LV-6"},
		{"LV-6_resolve_fork_by_device", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			return a.next(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 1, Hash: Hash{3}}}).Sign(a.keys["d0"])
		}, ErrUnauthorised, "LV-6"},
		{"LV-6_resolve_fork_recovery_not_active_at_fork", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			a.addAuthority("r1", AuthorityRecovery, "d0")
			return a.next(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 1, Hash: Hash{3}}}).Sign(a.keys["r1"])
		}, ErrUnauthorised, "LV-6"},
		{"SR-1_unknown_signer", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(a.fresh())
		}, ErrUnauthorised, "SR-1"},
		{"SR-1_rotate_unknown_device", func(a *acct) *Entry {
			b, nid := a.rotateBody(ReasonScheduled)
			return a.next(TypeRotate, b).Sign(a.fresh(), nid)
		}, ErrUnauthorised, "SR-1"},
		{"SR-1_add_unknown_signer", func(a *acct) *Entry {
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("x", AuthorityDevice)}).Sign(a.fresh())
		}, ErrUnauthorised, "SR-1"},
		{"SR-1_remove_unknown_signer", func(a *acct) *Entry {
			return a.next(TypeRemoveAuthority, RemoveAuthorityBody{Authority: a.ids["d0"]}).Sign(a.fresh())
		}, ErrUnauthorised, "SR-1"},
		{"SR-1_add_credential_unknown_signer", func(a *acct) *Entry {
			return a.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: nameCT}).Sign(a.fresh())
		}, ErrUnauthorised, "SR-1"},
		{"SR-1_remove_credential_unknown_signer", func(a *acct) *Entry {
			return a.next(TypeRemoveCredential, RemoveCredentialBody{CredentialID: []byte{1}}).Sign(a.fresh())
		}, ErrUnauthorised, "SR-1"},
		{"SR-1_resolve_fork_unknown_signer", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			return a.next(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 1, Hash: Hash{3}}}).Sign(a.fresh())
		}, ErrUnauthorised, "SR-1"},
		{"AL-2_id_active", func(a *acct) *Entry {
			r := a.newAuthority("x", AuthorityDevice)
			r.ID = a.ids["d0"]
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: r}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-2"},
		{"AL-2_id_removed", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			a.remove("d1", "d0")
			a.rotate("d0")
			r := a.newAuthority("x", AuthorityDevice)
			r.ID = a.ids["d1"]
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: r}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-2"},
		{"AL-2_kid_active", func(a *acct) *Entry {
			r := a.newAuthority("x", AuthorityDevice)
			r.Bundle = KeyOf(a.keys["d0"].Bundle())
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: r}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-2"},
		{"AL-2_kid_identity", func(a *acct) *Entry {
			r := a.newAuthority("x", AuthorityDevice)
			r.Bundle = KeyOf(a.idents[0].Bundle())
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: r}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-2"},
		{"AL-2_credential_of_passkey", func(a *acct) *Entry {
			a.addAuthority("p1", AuthorityPasskey, "d0")
			r := a.newAuthority("p2", AuthorityPasskey)
			r.CredentialID = []byte("p1")
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: r}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-2"},
		{"AL-2_credential_login_only", func(a *acct) *Entry {
			a.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte("p2"), Name: nameCT}, "d0")
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("p2", AuthorityPasskey)}).
				Sign(a.keys["d0"])
		}, ErrMalformed, "AL-2"},
		{"AL-4_unknown", func(a *acct) *Entry {
			return a.next(TypeRemoveAuthority, RemoveAuthorityBody{Authority: ID{5}}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-4"},
		{"AL-4_removed", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			a.addAuthority("d2", AuthorityDevice, "d0")
			a.remove("d1", "d0")
			return a.next(TypeRemoveAuthority, RemoveAuthorityBody{Authority: a.ids["d1"]}).Sign(a.keys["d2"])
		}, ErrMalformed, "AL-4"},
		{"AL-4_last_device", func(a *acct) *Entry {
			a.addAuthority("p1", AuthorityPasskey, "d0")
			return a.next(TypeRemoveAuthority, RemoveAuthorityBody{Authority: a.ids["d0"]}).Sign(a.keys["p1"])
		}, ErrMalformed, "AL-4"},
		{"AL-5_add_while_pending", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			a.remove("d1", "d0")
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("x", AuthorityDevice)}).
				Sign(a.keys["d0"])
		}, ErrMalformed, "AL-5"},
		{"AL-6_epoch", func(a *acct) *Entry {
			b, nid := a.rotateBody(ReasonScheduled)
			b.Epoch = 5
			return a.next(TypeRotate, b).Sign(a.keys["d0"], nid)
		}, ErrMalformed, "AL-6"},
		{"AL-6_identity_seen", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			b, _ := a.rotateBody(ReasonScheduled)
			b.Identity = KeyOf(a.keys["d1"].Bundle())
			a.remove("d1", "d0")
			return a.next(TypeRotate, b).Sign(a.keys["d0"], a.keys["d1"])
		}, ErrMalformed, "AL-6"},
		{"AL-6_personal_epoch", func(a *acct) *Entry {
			b, nid := a.rotateBody(ReasonScheduled)
			b.PersonalEpoch = 3
			return a.next(TypeRotate, b).Sign(a.keys["d0"], nid)
		}, ErrMalformed, "AL-6"},
		{"AL-7_not_greater", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 1}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-7"},
		{"AL-7_unsupported", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: Version + 1}).Sign(a.keys["d0"])
		}, ErrUnsupportedVersion, "AL-7"},
		{"AL-8_empty_credential", func(a *acct) *Entry {
			return a.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte{}, Name: nameCT}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-8"},
		{"AL-8_long_credential", func(a *acct) *Entry {
			return a.next(TypeAddCredential, AddCredentialBody{CredentialID: make([]byte, 1024), Name: nameCT}).
				Sign(a.keys["d0"])
		}, ErrMalformed, "AL-8"},
		{"AL-8_name", func(a *acct) *Entry {
			return a.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: []byte{1}}).
				Sign(a.keys["d0"])
		}, ErrMalformed, "AL-8"},
		{"AL-8_in_use", func(a *acct) *Entry {
			a.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: nameCT}, "d0")
			return a.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: nameCT}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-8"},
		{"AL-8_remove_unknown", func(a *acct) *Entry {
			return a.next(TypeRemoveCredential, RemoveCredentialBody{CredentialID: []byte{1}}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-8"},
		{"AL-9_genesis", func(a *acct) *Entry {
			a.addAuthority("r1", AuthorityRecovery, "d0")
			return a.next(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 0, Hash: Hash{3}}}).Sign(a.keys["r1"])
		}, ErrMalformed, "AL-9"},
		{"AL-9_own_entry", func(a *acct) *Entry {
			e := a.addAuthority("r1", AuthorityRecovery, "d0")
			return a.next(TypeResolveFork, ResolveForkBody{Abandoned: e.Ref()}).Sign(a.keys["r1"])
		}, ErrMalformed, "AL-9"},
		{"AL-9_future", func(a *acct) *Entry {
			a.addAuthority("r1", AuthorityRecovery, "d0")
			return a.next(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 9, Hash: Hash{3}}}).Sign(a.keys["r1"])
		}, ErrMalformed, "AL-9"},
		{"C1_removed_authority_signs", func(a *acct) *Entry {
			a.addAuthority("d1", AuthorityDevice, "d0")
			a.remove("d1", "d0")
			a.rotate("d0")
			return a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(a.keys["d1"])
		}, ErrUnauthorised, "SR-1"},
	}
}

// sorted returns a copy with the signatures sorted (test helper for forged signature sets).
func (e *Entry) sorted() *Entry {
	out := e.WithSigs(e.Sigs)
	sortSigs(out.Sigs)
	return out
}

func TestAccountRules(t *testing.T) {
	for _, c := range accountCases() {
		t.Run(c.name, func(t *testing.T) {
			a := newAcct(t, 20)
			bad := c.bad(a)
			l := a.replay()
			n := l.Len()
			err := l.Append(bad)
			wantRule(t, err, c.err, c.rule)
			if l.Len() != n {
				t.Fatal("state changed on error")
			}
		})
	}
}

// genesisCase is a rule violation of the account genesis.
type genesisCase struct {
	name string
	bad  func(a *acct) *Entry
	err  error
	rule string
}

func TestAccountGenesisRules(t *testing.T) {
	cases := []genesisCase{
		{"LV-2_prev", func(a *acct) *Entry {
			e := a.draft(0, hashp(Hash{1}), TypeGenesis, a.genesisBody(a.deviceRecord("d0")))
			return e.Sign(a.idents[0], a.keys["d0"])
		}, ErrChain, "LV-2"},
		{"LV-3_type", func(a *acct) *Entry {
			return a.draft(0, nil, TypeSetMinVersion, SetMinVersionBody{MinVersion: 1}).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"LV-3_body", func(a *acct) *Entry {
			return a.draft(0, nil, TypeGenesis, badBody).Sign(a.keys["d0"])
		}, ErrMalformed, "LV-3"},
		{"AL-1_account", func(a *acct) *Entry {
			b := a.genesisBody(a.deviceRecord("d0"))
			b.Account = ID{1}
			return a.draft(0, nil, TypeGenesis, b).Sign(a.idents[0], a.keys["d0"])
		}, ErrMalformed, "AL-1"},
		{"AL-1_not_device", func(a *acct) *Entry {
			r := a.newAuthority("p", AuthorityPasskey)
			return a.draft(0, nil, TypeGenesis, a.genesisBody(r)).Sign(a.idents[0], a.keys["p"])
		}, ErrMalformed, "AL-1"},
		{"AL-1_min_version_0", func(a *acct) *Entry {
			b := a.genesisBody(a.deviceRecord("d0"))
			b.MinVersion = 0
			return a.draft(0, nil, TypeGenesis, b).Sign(a.idents[0], a.keys["d0"])
		}, ErrMalformed, "AL-1"},
		{"AL-1_min_version_unsupported", func(a *acct) *Entry {
			b := a.genesisBody(a.deviceRecord("d0"))
			b.MinVersion = Version + 1
			return a.draft(0, nil, TypeGenesis, b).Sign(a.idents[0], a.keys["d0"])
		}, ErrUnsupportedVersion, "AL-1"},
		{"AU-1_record", func(a *acct) *Entry {
			r := a.deviceRecord("d0")
			r.Storage = ""
			return a.draft(0, nil, TypeGenesis, a.genesisBody(r)).Sign(a.idents[0], a.keys["d0"])
		}, ErrMalformed, "AU-1"},
		{"LV-6_one_signature", func(a *acct) *Entry {
			return a.draft(0, nil, TypeGenesis, a.genesisBody(a.deviceRecord("d0"))).Sign(a.keys["d0"])
		}, ErrUnauthorised, "LV-6"},
		{"LV-6_wrong_signer", func(a *acct) *Entry {
			return a.draft(0, nil, TypeGenesis, a.genesisBody(a.deviceRecord("d0"))).Sign(a.keys["d0"], a.fresh())
		}, ErrUnauthorised, "LV-6"},
		{"LV-5_identity_signature", func(a *acct) *Entry {
			e := a.draft(0, nil, TypeGenesis, a.genesisBody(a.deviceRecord("d0")))
			good := e.Sign(a.keys["d0"])
			other := a.draft(0, nil, TypeAnchor, AnchorBody{}).Sign(a.idents[0])
			return e.WithSigs(append(good.Sigs, other.Sigs...)).sorted()
		}, ErrSignature, "LV-5"},
		{"LV-5_authority_signature", func(a *acct) *Entry {
			e := a.draft(0, nil, TypeGenesis, a.genesisBody(a.deviceRecord("d0")))
			good := e.Sign(a.idents[0])
			other := a.draft(0, nil, TypeAnchor, AnchorBody{}).Sign(a.keys["d0"])
			return e.WithSigs(append(good.Sigs, other.Sigs...)).sorted()
		}, ErrSignature, "LV-5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newAcct(t, 40)
			l := NewAccountLog(a.id)
			wantRule(t, l.Append(c.bad(a)), c.err, c.rule)
			if l.Len() != 0 {
				t.Fatal("state changed")
			}
		})
	}
}

func TestRule_AL2_MaxActive(t *testing.T) {
	a := newAcct(t, 300)
	for i := 1; i < MaxActiveAuthorities; i++ {
		a.addAuthority("d"+string(rune('A'+i)), AuthorityDevice, "d0")
	}
	l := a.replay()
	err := l.Append(a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("x", AuthorityDevice)}).
		Sign(a.keys["d0"]))
	wantRule(t, err, ErrMalformed, "AL-2")
}

func TestAccountHonest(t *testing.T) {
	a := newAcct(t, 60)
	a.addAuthority("p1", AuthorityPasskey, "d0")
	a.addAuthority("r1", AuthorityRecovery, "p1")
	a.addAuthority("d1", AuthorityDevice, "r1")
	a.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte("c2"), Name: nameCT}, "d1")
	a.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte("c1"), Name: nameCT}, "d1")
	a.add(TypeRemoveCredential, RemoveCredentialBody{CredentialID: []byte("c2")}, "d0")
	a.remove("d1", "d0")
	a.remove("p1", "d0")
	a.rotate("d0")
	a.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte("c3"), Name: nameCT}, "d0")
	l := a.replay()

	if l.Account() != a.id {
		t.Fatal("account")
	}
	if l.Ref() != a.ref() {
		t.Fatal("ref")
	}
	if l.GenesisKid() != a.idents[0].Kid() {
		t.Fatal("genesis kid")
	}
	if l.Epoch().Epoch != 1 {
		t.Fatal("epoch")
	}
	if len(l.Epochs()) != 2 {
		t.Fatal("epochs")
	}
	if l.PendingRotation() {
		t.Fatal("pending")
	}
	if l.MinVersion() != 1 {
		t.Fatal("min version")
	}
	if pv, pe := l.PersonalVault(); pv != a.pv || pe != 1 {
		t.Fatal("personal vault")
	}
	if got := len(l.Authorities()); got != 4 {
		t.Fatal("authorities", got)
	}
	if c := l.Credentials(); len(c) != 2 || string(c[0].ID) != "c1" {
		t.Fatal("credentials")
	}
	d1, ok := l.Authority(a.ids["d1"])
	if !ok || !d1.Removed || d1.ActiveAt(d1.RemovedAt) || !d1.ActiveAt(d1.Added) || d1.ActiveAt(d1.Added-1) {
		t.Fatal("removed authority lifetime")
	}
	if _, ok := l.ActiveByKid(a.keys["d1"].Kid()); ok {
		t.Fatal("removed authority active")
	}
	if _, ok := l.ActiveAt(a.keys["d1"].Kid(), AuthorityDevice, 4); !ok {
		t.Fatal("d1 was active at 4")
	}
	if _, ok := l.ActiveAt(a.keys["d1"].Kid(), AuthorityPasskey, 4); ok {
		t.Fatal("kind filter")
	}
	if _, ok := l.ActiveAt(a.keys["d1"].Kid(), "", 4); !ok {
		t.Fatal("any kind")
	}
	if _, ok := l.ActiveAt(a.keys["d1"].Kid(), "", 20); ok {
		t.Fatal("not active at 20")
	}
	if !l.HasIdentity(a.idents[1].Kid()) || l.HasIdentity(a.keys["d0"].Kid()) {
		t.Fatal("HasIdentity")
	}
	info, err := l.IdentityAt(a.entries[3].Ref())
	ok0(t, err)
	if !info.Superseded || info.ByRotateAt != 9 || info.Epoch != 0 {
		t.Fatalf("identity info %+v", info)
	}
	info, err = l.IdentityAt(a.entries[10].Ref())
	ok0(t, err)
	if info.Superseded || info.Epoch != 1 {
		t.Fatalf("identity info %+v", info)
	}
	_, err = l.IdentityAt(LogRef{Seq: 99})
	wantRule(t, err, ErrRollback, "FR-2")
	_, err = l.IdentityAt(LogRef{Seq: 1})
	wantRule(t, err, ErrFork, "FR-2")
	if _, ok := l.Entry(99); ok {
		t.Fatal("entry 99")
	}
	if e, ok := l.Entry(0); !ok || e != a.entries[0] {
		t.Fatal("entry 0")
	}
	if s, ok := l.Find(a.entries[2].Hash()); !ok || s != 2 {
		t.Fatal("find")
	}
	if len(l.Entries()) != len(a.entries) || l.ID().Kind != KindAccount {
		t.Fatal("entries")
	}
	if (&chain{}).Head() != (LogRef{}) {
		t.Fatal("empty head")
	}
}

func TestAccountResolveForkHonest(t *testing.T) {
	a := newAcct(t, 70)
	a.addAuthority("r1", AuthorityRecovery, "d0")
	a.addAuthority("d1", AuthorityDevice, "d0")
	l := a.replay()
	if err := l.Append(a.next(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 2, Hash: Hash{9}}}).
		Sign(a.keys["r1"])); err != nil {
		t.Fatal(err)
	}
	if !l.PendingRotation() {
		t.Fatal("resolve-fork must set pending rotation")
	}
}

func TestRule_AL7_SetMinVersion(t *testing.T) {
	supportedVersion = 3
	defer func() { supportedVersion = Version }()
	a := newAcct(t, 75)
	a.add(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}, "d0")
	l := a.replay()
	if l.MinVersion() != 2 {
		t.Fatal("min version")
	}
	wantRule(t, l.Append(a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(a.keys["d0"])),
		ErrMalformed, "AL-7")
	wantRule(t, l.Append(a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 4}).Sign(a.keys["d0"])),
		ErrUnsupportedVersion, "AL-7")
}

// TestRule_AL2_IdentityKid: an authority never has an identity kid, also in the genesis (F2 follow-up).
func TestRule_AL2_IdentityKid(t *testing.T) {
	a := newAcct(t, 77)
	r := a.deviceRecord("d0")
	r.Bundle = KeyOf(a.idents[0].Bundle())
	g := a.draft(0, nil, TypeGenesis, a.genesisBody(r))
	l := NewAccountLog(a.id)
	wantRule(t, l.Append(g.Sign(a.idents[0])), ErrUnauthorised, "LV-6")
	wantRule(t, l.Append(g.Sign(a.idents[0]).WithSigs(append(g.Sign(a.idents[0]).Sigs, g.Sign(a.idents[0]).Sigs...))),
		ErrUnauthorised, "LV-4")
	if l.GenesisHash() != (Hash{}) {
		t.Fatal("empty log genesis hash")
	}
	if a.replay().GenesisHash() != a.entries[0].Hash() {
		t.Fatal("genesis hash")
	}
}

func TestEpochLookup(t *testing.T) {
	a := newAcct(t, 300)
	a.addAuthority("d1", AuthorityDevice, "d0")
	r := a.rotate("d0")
	l := a.replay()
	if _, ok := l.EpochOf(2); ok {
		t.Fatal("epoch 2")
	}
	e1, ok := l.EpochOf(1)
	if !ok || e1.AKPrev != (Hash{1}) || e1.Since != r.Seq {
		t.Fatal("epoch 1", e1)
	}
	if e0, _ := l.EpochOf(0); e0.AKPrev != (Hash{}) {
		t.Fatal("epoch 0 has no ak_prev")
	}
	if l.EpochAt(r.Seq-1).Epoch != 0 || l.EpochAt(r.Seq).Epoch != 1 || l.EpochAt(99).Epoch != 1 {
		t.Fatal("EpochAt")
	}
}
