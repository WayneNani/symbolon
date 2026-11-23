package logs

import (
	"errors"
	"testing"
)

// TestRule_AL13_EmergencyParams: every parameter violation of AL-13 is rejected, the boundaries are accepted.
func TestRule_AL13_EmergencyParams(t *testing.T) {
	own := func(a *acct, p *EmergencyParams) { p.Trustees[0].Account = a.id }
	cases := []struct {
		name string
		mut  func(a *acct, p *EmergencyParams)
		ok   bool
	}{
		{"valid", func(*acct, *EmergencyParams) {}, true},
		{"threshold_1", func(_ *acct, p *EmergencyParams) { p.Threshold = 1 }, false},
		{"threshold_above_n", func(_ *acct, p *EmergencyParams) { p.Threshold = 4 }, false},
		{"threshold_n", func(_ *acct, p *EmergencyParams) { p.Threshold = 3 }, true},
		{"too_many_trustees", func(_ *acct, p *EmergencyParams) { *p = *emergencyParams(2, MaxTrustees+1) }, false},
		{"max_trustees", func(_ *acct, p *EmergencyParams) { *p = *emergencyParams(2, MaxTrustees) }, true},
		{"wait_short", func(_ *acct, p *EmergencyParams) { p.Wait = MinEmergencyWait - 1 }, false},
		{"wait_long", func(_ *acct, p *EmergencyParams) { p.Wait = MaxEmergencyWait + 1 }, false},
		{"wait_max", func(_ *acct, p *EmergencyParams) { p.Wait = MaxEmergencyWait }, true},
		{"owner_is_trustee", own, false},
		{"unsorted", func(_ *acct, p *EmergencyParams) {
			p.Trustees[0], p.Trustees[1] = p.Trustees[1], p.Trustees[0]
		}, false},
		{"duplicate", func(_ *acct, p *EmergencyParams) { p.Trustees[1] = p.Trustees[0] }, false},
		{"no_trustees", func(_ *acct, p *EmergencyParams) { p.Trustees = nil }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newAcct(t, 40)
			r := a.newAuthority("em", AuthorityEmergency)
			c.mut(a, r.Emergency)
			l := a.replay()
			err := l.Append(a.next(TypeAddAuthority, AddAuthorityBody{Authority: r}).Sign(a.keys["d0"]))
			if c.ok {
				if err != nil {
					t.Fatal(err)
				}
				got, ok := l.ActiveEmergency()
				if !ok || got.ID != r.ID {
					t.Fatal("ActiveEmergency does not report the new authority")
				}
				return
			}
			wantRule(t, err, ErrMalformed, "AL-13")
		})
	}
}

// TestRule_AL14_EmergencySigner: the emergency authority signs only add-authority of a device; a second emergency
// authority is refused while one is active and accepted after the removal.
func TestRule_AL14_EmergencySigner(t *testing.T) {
	setup := func(t *testing.T) *acct {
		a := newAcct(t, 50)
		a.add(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("em", AuthorityEmergency)}, "d0")
		return a
	}
	cases := []struct {
		name string
		bad  func(a *acct) *Entry
		err  error
		rule string
	}{
		{"add_passkey", func(a *acct) *Entry {
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("p", AuthorityPasskey)}).Sign(a.keys["em"])
		}, ErrUnauthorised, "AL-14"},
		{"add_emergency", func(a *acct) *Entry {
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("em2", AuthorityEmergency)}).Sign(a.keys["em"])
		}, ErrUnauthorised, "AL-14"},
		{"remove_device", func(a *acct) *Entry {
			return a.next(TypeRemoveAuthority, RemoveAuthorityBody{Authority: a.ids["d0"]}).Sign(a.keys["em"])
		}, ErrUnauthorised, "AL-14"},
		{"set_min_version", func(a *acct) *Entry {
			return a.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}).Sign(a.keys["em"])
		}, ErrUnauthorised, "AL-14"},
		{"add_credential", func(a *acct) *Entry {
			return a.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: nameCT}).Sign(a.keys["em"])
		}, ErrUnauthorised, "AL-14"},
		{"second_emergency", func(a *acct) *Entry {
			return a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("em2", AuthorityEmergency)}).Sign(a.keys["d0"])
		}, ErrMalformed, "AL-13"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := setup(t)
			l := a.replay()
			wantRule(t, l.Append(c.bad(a)), c.err, c.rule)
		})
	}
	t.Run("activation", func(t *testing.T) {
		a := setup(t)
		a.add(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("d1", AuthorityDevice)}, "em")
		l := a.replay()
		d1, ok := l.Authority(a.ids["d1"])
		if !ok || d1.AddedBy != a.ids["em"] {
			t.Fatal("activation entry not applied")
		}
	})
	t.Run("veto_then_new_setup", func(t *testing.T) {
		a := setup(t)
		a.remove("em", "d0")
		a.rotate("d0")
		a.add(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("em2", AuthorityEmergency)}, "d0")
		l := a.replay()
		if got, _ := l.ActiveEmergency(); got.ID != a.ids["em2"] {
			t.Fatal("new setup not active")
		}
		// the removed authority cannot activate any more
		err := l.Append(a.next(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority("d1", AuthorityDevice)}).Sign(a.keys["em"]))
		if !errors.Is(err, ErrUnauthorised) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestEmergencyParamsIndex(t *testing.T) {
	p := emergencyParams(2, 3)
	for i := range 3 {
		x, ok := p.Index(trusteeRef(i + 1))
		if !ok || x != uint64(i+1) {
			t.Fatalf("trustee %d: index %d %v", i+1, x, ok)
		}
	}
	other := trusteeRef(2)
	other.Genesis = key(1).Kid()
	if _, ok := p.Index(other); ok {
		t.Fatal("trustee with another genesis kid has an index")
	}
}
