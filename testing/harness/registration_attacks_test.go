package harness_test

import (
	"context"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestRule_C1_ForeignRegistration: an authority registered at the server by a stolen session is not in the validated
// account log: the client reports it (LC-2, 05 RV-7), and it signs nothing the log accepts. The account's own device
// is not reported; what the server hides, the client cannot know.
func TestRule_C1_ForeignRegistration(t *testing.T) {
	n := newNet(t)
	x := n.create("alice")
	foreign := crypto.GenerateAuthorityKeys()
	id := logs.NewID()
	reg := registrations{}
	for _, a := range x.d.Log().Authorities() {
		reg.Authorities = append(reg.Authorities, sync.RegisteredAuthority{ID: a.ID, Kind: a.Kind, Kid: a.Bundle.B.Kid()})
	}
	c, err := x.e.CheckRegistrations(n.ctx, reg)
	noErr(t, err)
	if len(c.Findings) != 0 {
		t.Fatalf("own device reported: %+v", c)
	}
	reg.Authorities = append(reg.Authorities, sync.RegisteredAuthority{ID: id, Kind: logs.AuthorityDevice, Kid: foreign.Kid()})
	c, err = x.e.CheckRegistrations(n.ctx, reg)
	noErr(t, err)
	if len(c.Findings) != 1 || c.Findings[0].Reason != sync.RegistrationUnknown || c.Findings[0].Authority != id || c.Findings[0].Recent {
		t.Fatalf("findings %+v", c)
	}
	if _, known := x.d.Log().Authority(id); known {
		t.Fatal("the log took over the registration")
	}
}

// registrations is what the server lists as registered.
type registrations sync.Registrations

func (r registrations) ListAuthorities(context.Context) (sync.Registrations, error) {
	return sync.Registrations(r), nil
}
