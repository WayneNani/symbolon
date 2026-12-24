package access

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestRequestRoundTrip(t *testing.T) {
	s := newScene(t)
	r, w := s.request(t, s.bob, ModeRequest, logs.RoleWrite, t0+3600)
	if r.Expiry != t0+RequestLifetime || r.Time != t0 || r.V != Version {
		t.Fatalf("request %+v", r)
	}
	got, err := ParseRequest(w)
	ok(t, err)
	if got.Hash() != r.Hash() {
		t.Fatal("hash after parse")
	}
	v, err := Verify(w, s.vaultLog(), s.orgLog(), s.bob.log(t))
	ok(t, err)
	if v.Hash() != r.Hash() {
		t.Fatal("hash after verify")
	}
	// Two requests with the same parameters differ (fresh nonce).
	r2, _ := s.request(t, s.bob, ModeRequest, logs.RoleWrite, t0+3600)
	if r2.Hash() == r.Hash() {
		t.Fatal("nonce reused")
	}
}

// TestRequestRanges: AR-1 for new requests (NewRequest) and served ones (ParseRequest).
func TestRequestRanges(t *testing.T) {
	s := newScene(t)
	keys := s.bob.d.Identity()
	base := func() *Request {
		return &Request{V: Version, Vault: s.vaultID, Requester: s.bob.ref(), Ref: s.bob.d.Log().Head(),
			Mode: ModeRequest, Role: logs.RoleRead, Reason: "r", Nonce: logs.ID{1}, Time: t0, Expiry: t0 + 10}
	}
	cases := []struct {
		name  string
		mut   func(r *Request)
		valid bool
	}{
		{"valid", func(*Request) {}, true},
		{"mode_unknown", func(r *Request) { r.Mode = "other" }, false},
		{"mode_breakglass", func(r *Request) { r.Mode = ModeBreakGlass }, true},
		{"role_admin", func(r *Request) { r.Role = logs.RoleAdmin }, false},
		{"role_write", func(r *Request) { r.Role = logs.RoleWrite }, true},
		{"reason_max", func(r *Request) { r.Reason = strings.Repeat("a", MaxReason) }, true},
		{"reason_long", func(r *Request) { r.Reason = strings.Repeat("a", MaxReason+1) }, false},
		{"reason_not_nfc", func(r *Request) { r.Reason = "é" }, false},
		{"expiry_at_time", func(r *Request) { r.Expiry = t0 }, false},
		{"expiry_before_time", func(r *Request) { r.Expiry = t0 - 1 }, false},
		{"expiry_max", func(r *Request) { r.Expiry = t0 + RequestLifetime }, true},
		{"expiry_beyond", func(r *Request) { r.Expiry = t0 + RequestLifetime + 1 }, false},
		{"until_breakglass", func(r *Request) { r.Mode, r.Until = ModeBreakGlass, t0+10 }, false},
		{"until_at_time", func(r *Request) { r.Until = t0 }, false},
		{"until_before_time", func(r *Request) { r.Until = t0 - 1 }, false},
		{"until_after_time", func(r *Request) { r.Until = t0 + 1 }, true},
		{"until_max", func(r *Request) { r.Until = t0 + logs.MaxGrantLifetime }, true},
		{"until_beyond", func(r *Request) { r.Until = t0 + logs.MaxGrantLifetime + 1 }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := base()
			c.mut(r)
			_, err := ParseRequest(resign(t, r, keys))
			if c.valid {
				ok(t, err)
			} else {
				is(t, err, ErrRequest)
			}
		})
	}
	// NewRequest refuses the same out-of-range parameters.
	_, _, err := NewRequest(keys, s.bob.ref(), s.bob.d.Log().Head(), Params{Vault: s.vaultID, Mode: ModeRequest,
		Role: logs.RoleAdmin}, t0)
	is(t, err, ErrRequest)
}

func TestParseRequestMalformed(t *testing.T) {
	s := newScene(t)
	r, w := s.request(t, s.bob, ModeRequest, logs.RoleRead, 0)
	other := *r
	other.V = 2
	var badSig wire
	if err := cbor.Unmarshal(w, &badSig); err != nil {
		t.Fatal(err)
	}
	badSig.Sig = []byte{1, 2, 3}
	cases := map[string][]byte{
		"empty":         {},
		"not_cbor":      {0xff},
		"inner":         mustCBOR(wire{Request: []byte{0xff}, Sig: []byte{1}}),
		"version":       resign(t, &other, s.bob.d.Identity()),
		"signature":     mustCBOR(badSig),
		"trailing":      append(bytes.Clone(w), 0),
		"too_large":     make([]byte, MaxRequestSize+1),
		"unknown_field": mustCBOR(map[string]any{"request": mustCBOR(r), "sig": []byte{1}, "x": 1}),
		// Well-formed but not canonical: decoded values are discarded (keys out of order, a non-minimal integer).
		"outer_order": append(append(append(append([]byte{0xa2}, mustCBOR("request")...), mustCBOR(badSig.Request)...),
			mustCBOR("sig")...), mustCBOR(w0(t, w).Sig)...),
		"inner_integer": mustCBOR(wire{Request: nonMinimalV(t, badSig.Request), Sig: w0(t, w).Sig}),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseRequest(b)
			is(t, err, ErrRequest)
		})
	}
}

// TestParseRequestSizeLimit: an oversized wire is refused before decoding; a wire of exactly the limit reaches the
// decoder (a padded reason is still the same request format).
func TestParseRequestSizeLimit(t *testing.T) {
	s := newScene(t)
	r, _ := s.request(t, s.bob, ModeRequest, logs.RoleRead, 0)
	w := resign(t, r, s.bob.d.Identity())
	padded := append(bytes.Clone(w), make([]byte, MaxRequestSize-len(w))...)
	if len(padded) != MaxRequestSize {
		t.Fatal("padding")
	}
	if n := testing.AllocsPerRun(10, func() { _, _ = ParseRequest(oversized) }); n != 0 {
		t.Fatal("oversized wire decoded", n)
	}
	if n := testing.AllocsPerRun(10, func() { _, _ = ParseRequest(padded) }); n == 0 {
		t.Fatal("a wire of exactly the limit was not decoded")
	}
}

var oversized = make([]byte, MaxRequestSize+1)

func TestVerify(t *testing.T) {
	s := newScene(t)
	v, o := s.vaultLog(), s.orgLog()
	r, w := s.request(t, s.bob, ModeRequest, logs.RoleRead, 0)
	_, err := Verify(w, v, o, s.bob.log(t))
	ok(t, err)
	t.Run("malformed", func(t *testing.T) {
		_, err := Verify([]byte{0xff}, v, o, s.bob.log(t))
		is(t, err, ErrRequest)
	})
	t.Run("other_vault", func(t *testing.T) {
		x := *r
		x.Vault = logs.ID{0x0c}
		_, err := Verify(resign(t, &x, s.bob.d.Identity()), v, o, s.bob.log(t))
		is(t, err, ErrRequest)
	})
	t.Run("account_owned_vault", func(t *testing.T) {
		av := accountVault(t, s)
		x := *r
		x.Vault = av.Vault()
		_, err := Verify(resign(t, &x, s.bob.d.Identity()), av, o, s.bob.log(t))
		is(t, err, ErrRequest)
	})
	t.Run("other_org", func(t *testing.T) {
		s2 := newScene(t)
		s2.orgID = logs.ID{0x0d}
		s2.org = nil
		s2.org = append(s2.org, s2.entry(&s2.org, logs.LogID{Kind: logs.KindOrg, ID: s2.orgID}, logs.TypeGenesis,
			logs.OrgGenesisBody{Org: s2.orgID, Owner: s2.alice.ref(), Threshold: 1}, nil))
		_, err := Verify(w, v, s2.orgLog(), s.bob.log(t))
		is(t, err, ErrRequest)
	})
	t.Run("not_member", func(t *testing.T) {
		_, we := s.request(t, s.ev, ModeRequest, logs.RoleRead, 0)
		_, err := Verify(we, v, o, s.ev.log(t))
		is(t, err, ErrNotMember)
	})
	t.Run("removed_member", func(t *testing.T) {
		s3 := newScene(t)
		s3.org = append(s3.org, s3.entry(&s3.org, logs.LogID{Kind: logs.KindOrg, ID: s3.orgID}, logs.TypeRemoveMember,
			logs.RemoveMemberBody{Member: s3.carol.id()}, nil))
		_, wc := s3.request(t, s3.carol, ModeRequest, logs.RoleRead, 0)
		_, err := Verify(wc, s3.vaultLog(), s3.orgLog(), s3.carol.log(t))
		is(t, err, ErrNotMember)
	})
	t.Run("other_genesis", func(t *testing.T) {
		x := *r
		x.Requester.Genesis = crypto.Kid{1}
		_, err := Verify(resign(t, &x, s.bob.d.Identity()), v, o, s.bob.log(t))
		is(t, err, ErrNotMember)
	})
	t.Run("requester_claims_other_member", func(t *testing.T) {
		// eve signs at her own position but names bob as the requester; checked against eve's log.
		x := *r
		x.Ref = s.ev.d.Log().Head()
		_, err := Verify(resign(t, &x, s.ev.d.Identity()), v, o, s.ev.log(t))
		is(t, err, ErrRequest)
	})
	t.Run("requester_log_mismatch", func(t *testing.T) {
		_, err := Verify(w, v, o, s.carol.log(t))
		is(t, err, ErrRequest)
	})
	t.Run("ref_beyond_log", func(t *testing.T) {
		x := *r
		x.Ref.Seq = 99
		_, err := Verify(resign(t, &x, s.bob.d.Identity()), v, o, s.bob.log(t))
		is(t, err, ErrRequest)
	})
	t.Run("forged_signature", func(t *testing.T) {
		_, err := Verify(resign(t, r, s.carol.d.Identity()), v, o, s.bob.log(t))
		is(t, err, ErrRequest)
	})
}

// accountVault returns a vault log owned by alice's account.
func accountVault(t *testing.T, s *scene) *logs.VaultLog {
	t.Helper()
	id := logs.ID{0x0e}
	var list []*logs.Entry
	ref := s.alice.ref()
	list = append(list, s.entry(&list, logs.LogID{Kind: logs.KindVault, ID: id}, logs.TypeGenesis,
		logs.VaultGenesisBody{Vault: id, Owner: logs.Owner{Account: &ref}, Kind: logs.VaultShared}, nil))
	v, err := logs.ReplayVault(id, s.dir, list)
	ok(t, err)
	return v
}

func TestStatus(t *testing.T) {
	s := newScene(t)
	r, _ := s.request(t, s.bob, ModeRequest, logs.RoleRead, 0)
	bg, _ := s.request(t, s.carol, ModeBreakGlass, logs.RoleRead, 0)
	v := s.vaultLog()
	want := func(v *logs.VaultLog, r *Request, now uint64, st string, err error) {
		t.Helper()
		if got := Status(v, r, now); got != st {
			t.Fatalf("status %s, want %s", got, st)
		}
		got := Open(v, r, now)
		if err == nil {
			ok(t, got)
			return
		}
		is(t, got, err)
	}
	want(v, r, t0, StatusOpen, nil)
	want(v, r, r.Expiry-1, StatusOpen, nil)
	want(v, r, r.Expiry, StatusExpired, ErrExpired)
	want(v, r, r.Expiry+1, StatusExpired, ErrExpired)
	want(v, bg, t0, StatusNoSetup, ErrVetoed)
	s.setup(s.carol, logs.RoleWrite, 0)
	want(s.vaultLog(), bg, t0, StatusNoSetup, ErrVetoed) // role differs
	bgw, _ := s.request(t, s.bob, ModeBreakGlass, logs.RoleWrite, 0)
	s.setup(s.bob, logs.RoleRead, 0)
	want(s.vaultLog(), bgw, t0, StatusNoSetup, ErrVetoed) // role differs the other way
	s.addVault(logs.TypeEndBreakGlass, logs.EndBreakGlassBody{Responder: s.bob.id()})
	s.addVault(logs.TypeEndBreakGlass, logs.EndBreakGlassBody{Responder: s.carol.id()})
	s.setup(s.carol, logs.RoleRead, 0)
	want(s.vaultLog(), bg, t0, StatusOpen, nil)
	h := r.Hash()
	s.grant(s.bob, logs.RoleRead, 0, &h)
	want(s.vaultLog(), r, t0, StatusGranted, ErrGranted)
	s.grant(s.carol, logs.RoleRead, 0, nil)
	want(s.vaultLog(), bg, t0, StatusMember, ErrPrincipal)
}

// TestBreakGlassBinding (15 BG-2, BG-3): a break-glass request belongs to the setup in force at its time. After a
// veto, a new setup of the same responder whose entry is later than the request leaves it without a setup; a setup
// entry at the request's time or before it is the request's setup.
func TestBreakGlassBinding(t *testing.T) {
	s := newScene(t)
	s.setup(s.carol, logs.RoleRead, 0)
	bg, _ := s.request(t, s.carol, ModeBreakGlass, logs.RoleRead, 0)
	if Status(s.vaultLog(), bg, t0) != StatusOpen {
		t.Fatal("not open under its setup")
	}
	s.addVault(logs.TypeEndBreakGlass, logs.EndBreakGlassBody{Responder: s.carol.id()})
	s.now = t0 + 1
	s.setup(s.carol, logs.RoleRead, 0)
	v := s.vaultLog()
	if st := Status(v, bg, t0+1); st != StatusNoSetup {
		t.Fatalf("revived: %s", st)
	}
	is(t, MayRelease(v, bg, 0, t0, t0+1), ErrVetoed)
	later, _, err := NewRequest(s.carol.d.Identity(), s.carol.ref(), s.carol.d.Log().Head(), Params{Vault: s.vaultID,
		Mode: ModeBreakGlass, Role: logs.RoleRead}, t0+1)
	ok(t, err)
	if Status(v, later, t0+1) != StatusOpen {
		t.Fatal("a request at the setup's time is not open")
	}
	// Another role and an earlier request: no setup either way.
	s.addVault(logs.TypeEndBreakGlass, logs.EndBreakGlassBody{Responder: s.carol.id()})
	s.now = t0 + 2
	s.setup(s.carol, logs.RoleWrite, 0)
	if st := Status(s.vaultLog(), bg, t0+2); st != StatusNoSetup {
		t.Fatalf("other role, earlier request: %s", st)
	}
}

func TestMayRelease(t *testing.T) {
	s := newScene(t)
	const wait = 600
	setup := s.setup(s.carol, logs.RoleRead, wait)
	bg, _ := s.request(t, s.carol, ModeBreakGlass, logs.RoleRead, 0)
	plain, _ := s.request(t, s.bob, ModeRequest, logs.RoleRead, 0)
	v := s.vaultLog()
	seen := uint64(t0 + 100)
	at, err := ReleaseTime(v, bg, setup.Seq, seen)
	ok(t, err)
	if at != seen+wait {
		t.Fatal("release time", at)
	}
	is(t, MayRelease(v, bg, setup.Seq, seen, seen+wait-1), ErrWaiting)
	ok(t, MayRelease(v, bg, setup.Seq, seen, seen+wait))
	ok(t, MayRelease(v, bg, setup.Seq, seen, seen+wait+1))
	is(t, MayRelease(v, bg, setup.Seq, seen, bg.Expiry), ErrExpired)
	is(t, MayRelease(v, plain, setup.Seq, seen, seen+wait), ErrRequest)
	is(t, MayRelease(v, bg, setup.Seq+1, seen, seen+wait), ErrVetoed)
	_, err = ReleaseTime(v, plain, setup.Seq, seen)
	is(t, err, ErrRequest)
	// The veto: the setup ended; and a new setup does not revive a request first seen under the old one.
	s.addVault(logs.TypeEndBreakGlass, logs.EndBreakGlassBody{Responder: s.carol.id()})
	_, err = ReleaseTime(s.vaultLog(), bg, setup.Seq, seen)
	is(t, err, ErrVetoed)
	is(t, MayRelease(s.vaultLog(), bg, setup.Seq, seen, seen+wait), ErrVetoed)
	s.setup(s.carol, logs.RoleRead, wait)
	is(t, MayRelease(s.vaultLog(), bg, setup.Seq, seen, seen+wait), ErrVetoed)
}

func TestExpired(t *testing.T) {
	s := newScene(t)
	s.grant(s.bob, logs.RoleRead, t0+100, nil)
	s.grant(s.carol, logs.RoleWrite, 0, nil)
	v := s.vaultLog()
	if got := Expired(v, t0+99); len(got) != 0 {
		t.Fatal("expired early", got)
	}
	got := Expired(v, t0+100)
	if len(got) != 1 || got[0] != s.bob.id() {
		t.Fatal("expired", got)
	}
	if got := Expired(v, t0+101); len(got) != 1 {
		t.Fatal("expired later", got)
	}
	if until, exp := GrantExpired(v, s.bob.id(), t0+99); exp || until != t0+100 {
		t.Fatal("bob before until", until, exp)
	}
	if until, exp := GrantExpired(v, s.bob.id(), t0+100); !exp || until != t0+100 {
		t.Fatal("bob at until", until, exp)
	}
	if until, exp := GrantExpired(v, s.carol.id(), t0+1e9); exp || until != 0 {
		t.Fatal("permanent grant", until, exp)
	}
	if _, exp := GrantExpired(v, s.ev.id(), t0+1e9); exp {
		t.Fatal("unknown account")
	}
	s.addVault(logs.TypeRevoke, logs.RevokeBody{Principal: s.bob.id(), Head: logs.NoHead()})
	if _, exp := GrantExpired(s.vaultLog(), s.bob.id(), t0+1e9); exp {
		t.Fatal("revoked principal")
	}
}

func TestInvariants(t *testing.T) {
	if ErrRequest.Error() != string(ErrRequest) {
		t.Fatal("error text")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("must did not panic")
		}
	}()
	must(0, ErrRequest)
}

// w0 decodes a wire.
func w0(t *testing.T, b []byte) wire {
	t.Helper()
	var w wire
	ok(t, cbor.Unmarshal(b, &w))
	return w
}

// nonMinimalV re-encodes the "v": 1 of an encoded request with a non-minimal integer (0x18 0x01).
func nonMinimalV(t *testing.T, enc []byte) []byte {
	t.Helper()
	i := bytes.Index(enc, []byte{0x61, 'v', 0x01})
	if i < 0 {
		t.Fatal("no v")
	}
	out := append(bytes.Clone(enc[:i]), 0x61, 'v', 0x18, 0x01)
	return append(out, enc[i+3:]...)
}
