package sync

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// TestPolicyAllowsUnknownHolder (13 PO-6): with device_storage "hardware", a holder that is no authority of the
// account (a machine) is refused.
func TestPolicyAllowsUnknownHolder(t *testing.T) {
	e := &Engine{cfg: Config{Account: NewLogReplica(ID{1}), Holder: ID{2}}}
	p := logs.DefaultPolicy()
	if err := e.policyAllows(ID{}, p); err != nil {
		t.Fatal(err)
	}
	p.DeviceStorage = logs.StorageHardware
	if err := e.policyAllows(ID{}, p); !errors.Is(err, logs.ErrPolicy) {
		t.Fatal(err)
	}
}

// TestIdPAllows (spec/24 IP-17): a login counts for the policy's issuer and client id from its time until
// time + max_age on the holder's clock; a clock that went back, another issuer or client id and a missing login
// refuse; machines are exempt.
func TestIdPAllows(t *testing.T) {
	now := uint64(10_000)
	v := &logs.IdPPolicy{Issuer: "https://idp.example.org", ClientID: "c", MaxAge: 3600}
	org := ID{7}
	e := &Engine{cfg: Config{Now: func() uint64 { return now }}, st: &ClientState{Joined: JoinedPairing}}
	if err := e.idpAllows(org, nil); err != nil {
		t.Fatal("no requirement:", err)
	}
	if err := e.idpAllows(org, v); !errors.Is(err, ErrIdPLogin) {
		t.Fatal("no login:", err)
	}
	e.st.IdP = []IdPLogin{{Org: org, Issuer: v.Issuer, ClientID: "c", At: 10_000}}
	for _, c := range []struct {
		name string
		now  uint64
		edit func(*IdPLogin)
		ok   bool
	}{
		{"at the login", 10_000, nil, true},
		{"just before max_age", 13_599, nil, true},
		{"at max_age", 13_600, nil, false},
		{"clock went back", 9_999, nil, false},
		{"other issuer (greater)", 10_000, func(l *IdPLogin) { l.Issuer = "https://other.example.org" }, false},
		{"other issuer (smaller)", 10_000, func(l *IdPLogin) { l.Issuer = "https://a.example.org" }, false},
		{"other client (greater)", 10_000, func(l *IdPLogin) { l.ClientID = "d" }, false},
		{"other client (smaller)", 10_000, func(l *IdPLogin) { l.ClientID = "b" }, false},
		{"other org", 10_000, func(l *IdPLogin) { l.Org = ID{8} }, false},
	} {
		now = c.now
		saved := e.st.IdP[0]
		if c.edit != nil {
			c.edit(&e.st.IdP[0])
		}
		err := e.idpAllows(org, v)
		e.st.IdP[0] = saved
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	now = 99_999
	if until, ok := e.IdPValidUntil(org, v); ok || until != 13_600 {
		t.Fatal(until, ok)
	}
	e.st.Joined = JoinedMachine
	if err := e.idpAllows(org, v); err != nil {
		t.Fatal("machine:", err)
	}
}
