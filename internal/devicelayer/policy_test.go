package devicelayer

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

func TestPolicyWith(t *testing.T) { // spec/13 PO-2, spec/24 IP-4
	const idp = "https://idp.example,app"
	policy := func(age uint64, group string) *logs.IdPPolicy {
		return &logs.IdPPolicy{Issuer: "https://idp.example", ClientID: "app", MaxAge: age, Group: group}
	}
	for value, want := range map[string]*logs.IdPPolicy{
		"none": nil, idp: policy(12*3600, ""), idp + ",7200": policy(7200, ""), idp + ",3h,the team,all": policy(3*3600, "the team,all"),
	} {
		p, err := PolicyWith(logs.DefaultPolicy(), map[string]string{logs.PolicyIdP: value})
		must(t, err)
		if (p.IdP == nil) != (want == nil) || want != nil && *p.IdP != *want {
			t.Errorf("%s: %+v", value, p.IdP)
		}
	}
	p, err := PolicyWith(logs.DefaultPolicy(), map[string]string{logs.PolicyShareLinks: logs.ShareLinksForbid, logs.PolicyExport: "false",
		logs.PolicyShareLinkMaxViews: "3", logs.PolicyIdP: idp})
	must(t, err)
	if p.ShareLinks != logs.ShareLinksForbid || p.Export || p.ShareLinkMaxViews != 3 || p.IdP == nil {
		t.Fatalf("policy %+v", p)
	}
	next, err := PolicyWith(p, map[string]string{logs.PolicyIdP: "none"})
	must(t, err)
	if next.IdP != nil || next.ShareLinks != logs.ShareLinksForbid || p.IdP == nil {
		t.Fatalf("policy %+v, before %+v", next, p)
	}
	const (
		number, boolean = "takes a number", "takes true or false"
		form, age       = "idp takes none or", "max_age is a number of seconds"
		schema, value   = "idp (24 IP-4", "(13 PO-2)"
	)
	for _, c := range []struct{ key, value, says string }{
		{"unheard", "1", `unknown policy key "unheard"`},
		{logs.PolicyShareLinks, "perhaps", value}, {logs.PolicyDeviceStorage, "paper", value}, {logs.PolicyMinClient, "0", value},
		{logs.PolicyMinClient, "x", number}, {logs.PolicyMinClient, "-1", number}, {logs.PolicySSHConfirm, "perhaps", boolean},
		{logs.PolicyIdP, "", form}, {logs.PolicyIdP, "nothing", form}, {logs.PolicyIdP, "https://idp.example", form},
		{logs.PolicyIdP, idp + ",x", age}, {logs.PolicyIdP, idp + ",-2h", age},
		{logs.PolicyIdP, idp + ",0s", schema}, {logs.PolicyIdP, idp + ",10m", schema}, {logs.PolicyIdP, "http://idp.example,app", schema},
		{logs.PolicyMinClient, strconv.Itoa(logs.PolicyLevel + 1), logs.ErrUnsupportedPolicy.Error()}, // nobody could take it back
	} {
		p, err := PolicyWith(logs.DefaultPolicy(), map[string]string{c.key: c.value})
		if p != nil || !errors.Is(err, ErrPolicyValue) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s=%s: %+v %v", c.key, c.value, p, err)
		}
	}
	if p, err := PolicyWith(logs.DefaultPolicy(), map[string]string{logs.PolicyMinClient: strconv.Itoa(logs.PolicyLevel)}); err != nil ||
		p.MinClient != logs.PolicyLevel {
		t.Errorf("the own level: %+v %v", p, err)
	}
	newer := logs.DefaultPolicy()
	newer.Unknown = []string{"later"}
	if _, err := PolicyWith(newer, nil); !errors.Is(err, logs.ErrUnsupportedPolicy) {
		t.Errorf("a policy of a newer client: %v", err)
	}
}

func (s *idpServer) ClearOrgIdP(context.Context, logs.ID) error {
	s.mirror = nil
	return s.clearErr
}

func TestFollowIdPPolicy(t *testing.T) { // spec/24 IP-15
	w := newWorld(t)
	srv, linked := &idpServer{}, 0
	follow := func() error {
		o, err := w.eng.SyncOrg(w.ctx, w.org)
		must(t, err)
		return FollowIdPPolicy(w.ctx, srv, o, func() { linked++ })
	}
	p := logs.DefaultPolicy()
	p.IdP = &logs.IdPPolicy{Issuer: "https://idp.example", ClientID: "c", MaxAge: 7200}
	_, err := w.eng.SetPolicy(w.ctx, w.d, w.org, p)
	must(t, err)
	must(t, follow())
	if srv.mirror == nil || *srv.mirror != *p.IdP || linked != 1 {
		t.Fatalf("mirror %+v, linked %d", srv.mirror, linked)
	}
	srv.failSet = true
	if err := follow(); !errors.Is(err, errInjected) {
		t.Fatalf("a refused mirror: %v", err)
	}
	_, err = w.eng.RecordIdPLogin(w.ctx, w.org, p.IdP.Issuer, p.IdP.ClientID, logs.Hash{1})
	must(t, err)
	_, err = w.eng.SetPolicy(w.ctx, w.d, w.org, logs.DefaultPolicy())
	must(t, err)
	linked = 0
	for _, c := range []struct{ err, want error }{{nil, nil}, {sync.ErrNotFound, nil}, {errInjected, errInjected}} {
		srv.clearErr = c.err
		if err := follow(); !errors.Is(err, c.want) || srv.mirror != nil || linked != 0 {
			t.Errorf("%v: %v, mirror %+v, linked %d", c.err, err, srv.mirror, linked)
		}
	}
}
