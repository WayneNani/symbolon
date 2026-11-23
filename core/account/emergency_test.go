package account

import (
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

func emergencyParams() logs.EmergencyParams {
	var a, b logs.ID
	a[0], b[0] = 0xe1, 0xe2
	k := crypto.GenerateAuthorityKeys().Kid()
	return logs.EmergencyParams{Threshold: 2, Wait: logs.MinEmergencyWait,
		Trustees: []logs.AccountRef{{Account: a, Genesis: k}, {Account: b, Genesis: k}}}
}

func TestAddEmergencyAndJoin(t *testing.T) {
	w, d := newWorld(t)
	bad := emergencyParams()
	bad.Threshold = 1
	_, _, _, err := d.AddEmergency(bad)
	is(t, err, logs.ErrMalformed) // AL-13, checked on commit
	secret, id, out, err := d.AddEmergency(emergencyParams())
	ok(t, err)
	w.store(out)
	if len(secret) != crypto.KeySize {
		t.Fatal("secret size")
	}
	join := func(p EmergencyJoin) (*Device, *Output, error) { return JoinEmergency(w.account, p, opts("heir")) }
	_, _, err = JoinEmergency(w.account, EmergencyJoin{}, Options{})
	is(t, err, ErrOptions)
	_, _, err = join(EmergencyJoin{Served: w.served()[1:], Envelopes: w.envs, Authority: id, Secret: secret})
	is(t, err, logs.ErrChain)
	_, _, err = join(EmergencyJoin{Served: w.served(), Envelopes: w.envs, Authority: logs.ID{9}, Secret: secret})
	is(t, err, ErrCode) // unknown authority
	_, _, err = join(EmergencyJoin{Served: w.served(), Envelopes: w.envs, Authority: d.Authority(), Secret: secret})
	is(t, err, ErrCode) // not an emergency authority
	_, _, err = join(EmergencyJoin{Served: w.served(), Envelopes: w.envs, Authority: id, Secret: secret[:4]})
	is(t, err, ErrCode) // secret too short to derive
	_, _, err = join(EmergencyJoin{Served: w.served(), Envelopes: w.envs, Authority: id, Secret: prf(3)})
	is(t, err, logs.ErrBinding) // wrong secret
	_, _, err = join(EmergencyJoin{Served: w.served(), Envelopes: Envelopes{}, Authority: id, Secret: secret})
	is(t, err, logs.ErrEnvelope)
	r, out2, err := join(EmergencyJoin{Served: w.served(), Envelopes: w.envs, Authority: id, Secret: secret})
	ok(t, err)
	if r.Status() != StatusUnconfirmed {
		t.Fatal("activated device must be unconfirmed")
	}
	if got, _ := r.RecoveryAuthority(); got != id {
		t.Fatal("emergency authority not recorded for completion")
	}
	act := out2.Account[0]
	if act.Sigs[0].Kid != must(crypto.DeriveAuthorityKeys(secret, id[:])).Kid() {
		t.Fatal("activation entry not signed by the emergency authority")
	}
	w.store(out2)
	_, _, _, err = r.AddEmergency(emergencyParams())
	is(t, err, logs.ErrUnconfirmed) // AL-12: the activated device writes nothing before confirmation
	ok(t, r.ConfirmByHistory(r.Log().Head()))
	out3, err := r.CompleteRecovery(w.personal())
	ok(t, err)
	w.store(out3)
	// the veto (or completion) removed the authority: the secret is useless now (EA-21)
	_, _, err = join(EmergencyJoin{Served: w.served(), Envelopes: w.envs, Authority: id, Secret: secret})
	is(t, err, ErrCode)
}
