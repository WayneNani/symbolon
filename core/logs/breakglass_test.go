package logs

import (
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// timed builds the next entry of the world at time tm, signed by name.
func (w *world) timed(typ string, body any, name string, tm uint64) *Entry {
	w.t.Helper()
	e := w.draft(typ, body, name)
	e.Time = tm
	return e.WithSigs(nil).Sign(w.accts[name].identity())
}

func (w *world) setup(name string, role Role, wait, duration uint64) BreakGlassBody {
	return BreakGlassBody{Responder: w.accts[name].ref(), Role: role, Wait: wait, Duration: duration}
}

func TestTemporaryGrant(t *testing.T) {
	const tm = 1000
	_, vw := orgVault(t)
	temp := vw.grantBody("carol", RoleRead, 0)
	temp.Until = tm + 3600
	req := Hash{0x51}
	temp.Request = &req
	e := vw.timed(TypeGrant, temp, "bob", tm)
	vw.entries = append(vw.entries, e)
	v := vw.vault()
	p, _ := v.Principal(vw.accts["carol"].id)
	if p.Until != tm+3600 {
		t.Fatal("until", p.Until)
	}
	if seq, ok := v.GrantedRequest(req); !ok || seq != e.Seq {
		t.Fatal("granted request", seq, ok)
	}
	if _, ok := v.GrantedRequest(Hash{0x52}); ok {
		t.Fatal("unknown request granted")
	}
	// TG-2: read ↔ write keeps until; admin is refused.
	ok0(t, v.Append(vw.add(TypeSetRole, VaultSetRoleBody{Principal: vw.accts["carol"].id, Role: RoleWrite}, "bob")))
	wantRule(t, v.Append(vw.draft(TypeSetRole, VaultSetRoleBody{Principal: vw.accts["carol"].id, Role: RoleAdmin},
		"bob")), ErrMalformed, "TG-2")
	// Revoke and a permanent grant again: until is gone; then admin is fine.
	ok0(t, v.Append(vw.add(TypeRevoke, RevokeBody{Principal: vw.accts["carol"].id}, "bob")))
	ok0(t, v.Append(vw.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(vw.log.ID, 1, ak(1)),
		Envelopes: []EnvelopeRef{}}, "bob")))
	ok0(t, v.Append(vw.add(TypeGrant, vw.grantBody("carol", RoleRead, 1), "bob")))
	if p.Until != 0 {
		t.Fatal("until after permanent grant", p.Until)
	}
	ok0(t, v.Append(vw.add(TypeSetRole, VaultSetRoleBody{Principal: vw.accts["carol"].id, Role: RoleAdmin}, "bob")))
	// AR-7: a second grant naming the same request.
	again := vw.grantBody("dave", RoleRead, 1)
	again.Request = &req
	wantRule(t, v.Append(vw.draft(TypeGrant, again, "bob")), ErrMalformed, "AR-7")
}

func TestTemporaryGrantRules(t *testing.T) {
	const tm = 5000
	cases := []struct {
		name  string
		mut   func(w *world, b *GrantBody)
		tm    uint64
		err   error
		rule  string
		valid bool
	}{
		{"until_at_time", func(_ *world, b *GrantBody) { b.Until = tm }, tm, ErrMalformed, "TG-1", false},
		{"until_before_time", func(_ *world, b *GrantBody) { b.Until = tm - 1 }, tm, ErrMalformed, "TG-1", false},
		{"until_after_time", func(_ *world, b *GrantBody) { b.Until = tm + 1 }, tm, nil, "", true},
		{"until_max", func(_ *world, b *GrantBody) { b.Until = tm + MaxGrantLifetime }, tm, nil, "", true},
		{"until_beyond_max", func(_ *world, b *GrantBody) { b.Until = tm + MaxGrantLifetime + 1 }, tm, ErrMalformed, "TG-1", false},
		{"until_wraps", func(_ *world, b *GrantBody) { b.Until = ^uint64(0) - 5 }, ^uint64(0) - 10, ErrMalformed, "TG-1", false},
		{"until_admin", func(_ *world, b *GrantBody) { b.Until, b.Role = tm+10, RoleAdmin }, tm, ErrMalformed, "TG-2", false},
		{"until_write", func(_ *world, b *GrantBody) { b.Until, b.Role = tm+10, RoleWrite }, tm, nil, "", true},
		{"until_machine", func(_ *world, b *GrantBody) {
			m := ID{0x6d}
			b.Principal = Principal{Machine: &m}
			b.Until = tm + 10
		}, tm, ErrMalformed, "TG-1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := sharedVault(t)
			v := w.vault()
			b := w.grantBody("dave", RoleRead, 0)
			c.mut(w, &b)
			err := v.Append(w.timed(TypeGrant, b, "alice", c.tm))
			if c.valid {
				ok0(t, err)
				return
			}
			wantRule(t, err, c.err, c.rule)
		})
	}
}

func TestBreakGlassSetup(t *testing.T) {
	_, vw := orgVault(t)
	vw.add(TypeBreakGlass, vw.setup("carol", RoleRead, 3600, 7200), "bob")
	v := vw.vault()
	carol, dave := vw.accts["carol"].id, vw.accts["dave"].id
	bg, ok := v.BreakGlass(carol)
	if !ok || bg.Wait != 3600 || bg.Duration != 7200 || bg.Role != RoleRead || bg.Seq != 1 || bg.End != 0 {
		t.Fatalf("setup %+v %v", bg, ok)
	}
	if _, ok := v.BreakGlass(dave); ok {
		t.Fatal("dave has no setup")
	}
	if len(v.BreakGlasses()) != 1 {
		t.Fatal("setups")
	}
	// BG-1: a second setup for carol.
	wantRule(t, v.Append(vw.draft(TypeBreakGlass, vw.setup("carol", RoleWrite, 0, 900), "bob")), ErrMalformed, "BG-1")
	// BG-2: end carol's setup; ending again or ending dave's (none) fails.
	ok0(t, v.Append(vw.add(TypeEndBreakGlass, EndBreakGlassBody{Responder: carol}, "bob")))
	if _, ok := v.BreakGlass(carol); ok {
		t.Fatal("ended setup still active")
	}
	wantRule(t, v.Append(vw.draft(TypeEndBreakGlass, EndBreakGlassBody{Responder: carol}, "bob")), ErrMalformed, "BG-2")
	wantRule(t, v.Append(vw.draft(TypeEndBreakGlass, EndBreakGlassBody{Responder: dave}, "bob")), ErrMalformed, "BG-2")
	// A new setup after the end; a grant to the responder ends it (BG-2).
	ok0(t, v.Append(vw.add(TypeBreakGlass, vw.setup("carol", RoleWrite, 0, 900), "bob")))
	ok0(t, v.Append(vw.add(TypeBreakGlass, vw.setup("dave", RoleRead, MaxBreakGlassWait, MaxBreakGlassDuration), "bob")))
	g := vw.grantBody("carol", RoleWrite, 0)
	g.Until = 900
	ok0(t, v.Append(vw.add(TypeGrant, g, "bob")))
	if _, ok := v.BreakGlass(carol); ok {
		t.Fatal("setup survives the grant")
	}
	if _, ok := v.BreakGlass(dave); !ok {
		t.Fatal("dave's setup ended by carol's grant")
	}
	// BG-1: the responder is an active principal now.
	wantRule(t, v.Append(vw.draft(TypeBreakGlass, vw.setup("carol", RoleRead, 0, 900), "bob")), ErrMalformed, "BG-1")
	// Replay from genesis gives the same state.
	r := vw.vault()
	if len(r.BreakGlasses()) != 1 {
		t.Fatal("replayed setups", r.BreakGlasses())
	}
}

func TestBreakGlassRules(t *testing.T) {
	cases := []struct {
		name string
		body func(w *world) any
		who  string
		err  error
		rule string
	}{
		{"role_admin", func(w *world) any { return w.setup("carol", RoleAdmin, 0, 900) }, "bob", ErrMalformed, "BG-1"},
		{"role_empty", func(w *world) any { return w.setup("carol", RoleNone, 0, 900) }, "bob", ErrMalformed, "BG-1"},
		{"wait_beyond", func(w *world) any { return w.setup("carol", RoleRead, MaxBreakGlassWait+1, 900) }, "bob", ErrMalformed, "BG-1"},
		{"duration_short", func(w *world) any { return w.setup("carol", RoleRead, 0, MinBreakGlassDuration-1) }, "bob", ErrMalformed, "BG-1"},
		{"duration_long", func(w *world) any { return w.setup("carol", RoleRead, 0, MaxBreakGlassDuration+1) }, "bob", ErrMalformed, "BG-1"},
		{"not_member", func(w *world) any { return w.setup("eve", RoleRead, 0, 900) }, "bob", ErrUnauthorised, "BG-1"},
		{"unknown_account", func(w *world) any {
			b := w.setup("carol", RoleRead, 0, 900)
			b.Responder.Account = ID{0x42}
			return b
		}, "bob", ErrUnauthorised, "BG-1"},
		{"other_genesis", func(w *world) any {
			b := w.setup("carol", RoleRead, 0, 900)
			b.Responder.Genesis = crypto.Kid{1}
			return b
		}, "bob", ErrUnauthorised, "BG-1"},
		{"responder_principal", func(w *world) any { return w.setup("bob", RoleRead, 0, 900) }, "bob", ErrMalformed, "BG-1"},
		{"bad_body", func(*world) any { return AnchorBody{} }, "bob", ErrMalformed, "LV-3"},
		{"not_admin", func(w *world) any { return w.setup("carol", RoleRead, 0, 900) }, "carol", ErrUnauthorised, "SR-4"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, vw := orgVault(t)
			v := vw.vault()
			wantRule(t, v.Append(vw.draft(TypeBreakGlass, c.body(vw), c.who)), c.err, c.rule)
		})
	}
	t.Run("end_bad_body", func(t *testing.T) {
		_, vw := orgVault(t)
		v := vw.vault()
		wantRule(t, v.Append(vw.draft(TypeEndBreakGlass, AnchorBody{}, "bob")), ErrMalformed, "LV-3")
	})
	t.Run("account_owned", func(t *testing.T) {
		w := sharedVault(t)
		v := w.vault()
		wantRule(t, v.Append(w.draft(TypeBreakGlass, w.setup("dave", RoleRead, 0, 900), "alice")), ErrMalformed, "BG-1")
		wantRule(t, v.Append(w.draft(TypeEndBreakGlass, EndBreakGlassBody{Responder: w.accts["dave"].id}, "alice")),
			ErrMalformed, "BG-1")
	})
}

// TestBreakGlassLimit: at most MaxBreakGlassSetups active setups per vault (BG-1).
func TestBreakGlassLimit(t *testing.T) {
	names := []string{"alice"}
	for i := range MaxBreakGlassSetups + 1 {
		names = append(names, fmt.Sprintf("m%02d", i))
	}
	ow := newWorld(t, KindOrg, names...)
	ow.add(TypeGenesis, OrgGenesisBody{Org: ow.log.ID, Owner: ow.accts["alice"].ref(), Threshold: 1}, "alice")
	for _, n := range names[1:] {
		ow.add(TypeAddMember, AddMemberBody{Member: ow.accts[n].ref(), Role: OrgMember}, "alice")
	}
	o := ow.org()
	ok0(t, ow.dir.AddOrg(o))
	vw := &world{t: t, dir: ow.dir, accts: ow.accts, log: LogID{Kind: KindVault, ID: idOf(6, 9)}}
	ref, or := o.Head(), o.Ref()
	vw.orgRef = &ref
	vw.add(TypeGenesis, VaultGenesisBody{Vault: vw.log.ID, Owner: Owner{Org: &or}, Kind: VaultShared}, "alice")
	for _, n := range names[1:MaxBreakGlassSetups] {
		vw.add(TypeBreakGlass, vw.setup(n, RoleRead, 0, 900), "alice")
	}
	v := vw.vault()
	last := names[MaxBreakGlassSetups]
	ok0(t, v.Append(vw.add(TypeBreakGlass, vw.setup(last, RoleRead, 0, 900), "alice")))
	extra := names[MaxBreakGlassSetups+1]
	wantRule(t, v.Append(vw.draft(TypeBreakGlass, vw.setup(extra, RoleRead, 0, 900), "alice")), ErrMalformed, "BG-1")
	// Ending one makes room again.
	ok0(t, v.Append(vw.add(TypeEndBreakGlass, EndBreakGlassBody{Responder: vw.accts[last].id}, "alice")))
	ok0(t, v.Append(vw.add(TypeBreakGlass, vw.setup(extra, RoleRead, 0, 900), "alice")))
}

// TestBreakGlassPendingAnchor: a setup appended after an object that waits for an anchor (AN-1) is not active at
// the usable head.
func TestBreakGlassPendingAnchor(t *testing.T) {
	_, vw := orgVault(t)
	pre := vw.rotateAccount("bob")
	vw.entries = append(vw.entries, vw.draftAt(TypeBreakGlass, vw.setup("carol", RoleRead, 0, 900), "bob", 0, pre))
	v, err := ReplayVault(vw.log.ID, vw.dir, vw.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	if _, ok := v.BreakGlass(vw.accts["carol"].id); ok {
		t.Fatal("setup active before its anchor")
	}
	if len(v.BreakGlasses()) != 0 {
		t.Fatal("setups before the anchor")
	}
}

// TestBreakGlassEndPendingAnchor: an end-breakglass that waits for an anchor (AN-1) does not end the setup at the
// usable head yet.
func TestBreakGlassEndPendingAnchor(t *testing.T) {
	_, vw := orgVault(t)
	g := vw.grantBody("alice", RoleAdmin, 0)
	vw.add(TypeGrant, g, "bob")
	vw.add(TypeBreakGlass, vw.setup("carol", RoleRead, 0, 900), "bob")
	pre := vw.rotateAccount("alice")
	vw.entries = append(vw.entries, vw.draftAt(TypeEndBreakGlass, EndBreakGlassBody{Responder: vw.accts["carol"].id},
		"alice", 0, pre))
	v, err := ReplayVault(vw.log.ID, vw.dir, vw.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	if bg, ok := v.BreakGlass(vw.accts["carol"].id); !ok || bg.End != 3 {
		t.Fatalf("setup at the usable head %+v %v", bg, ok)
	}
}
