package mobile

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/internal/vaultapp"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestAlertsAndTransparency: the notification area and the transparency status cross the bridge; an
// account change of the laptop is acknowledged, the witnesses are set and cleared.
func TestAlertsAndTransparency(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	_, out, err := w.laptop.d.AddRecoveryCodes()
	must(t, err)
	must(t, w.laptop.eng.Publish(w.ctx, out))
	_, err = p.app.SyncNow()
	must(t, err)
	l, err := read[[]vaultapp.SecurityAlert](p.app.Alerts())
	must(t, err)
	change := p.alert("account-change")
	if change == nil || len(change.Changes) != 8 || deref(change.Decision) != "acknowledge" || change.At == nil ||
		change.Changes[0].Type != "add-authority" || change.Changes[0].Kind != "recovery" {
		t.Fatalf("alerts %+v", change)
	}
	o, err := read[vaultapp.Overview](p.app.Overview())
	must(t, err)
	if o.Alerts != len(l) || o.Alarm {
		t.Fatalf("overview %+v", o)
	}
	must(t, p.app.ResolveAlert(change.ID, "acknowledge"))
	wantCode(t, p.app.ResolveAlert(change.ID, "acknowledge"), vaultapp.CodeNotFound)

	keys := strings.Join(memserver.NewCosigner("w1", false).Keys(), "\n")
	must(t, p.app.SetWitnesses(" "+keys+"\n", 1))
	tr, err := read[vaultapp.TransparencyView](p.app.Transparency())
	must(t, err)
	if !tr.On || tr.Size == 0 || tr.Threshold != 1 || len(tr.Witnesses) != 1 || tr.Witnesses[0].Name != "w1" || strings.Join(tr.Witnesses[0].Keys, "\n") != keys ||
		!tr.Witnesses[0].PostQuantum || tr.Generation != 1 ||
		!tr.Witnesses[0].Stale || tr.Own != "unwitnessed" || tr.Alarm != nil || len(tr.Conflicts) != 0 || tr.Problem != nil {
		t.Fatalf("transparency %+v", tr)
	}
	wantCode(t, p.app.SetWitnesses("zz", 1), vaultapp.CodeInvalid)
	must(t, p.app.SetWitnesses("", 0))
	wantCode(t, p.app.ConfirmGeneration(1), vaultapp.CodeInvalid)

	p.app.Lock()
	_, err = p.app.Alerts()
	wantCode(t, err, vaultapp.CodeLocked)
	_, err = p.app.Transparency()
	wantCode(t, err, vaultapp.CodeLocked)
}
