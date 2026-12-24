package mobile

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/internal/vaultapp"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestAlertsAndTransparency: the notification area and the transparency status cross the bridge as gobind types; an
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
	l, err := p.app.Alerts()
	must(t, err)
	var change *Alert
	for i := range l.Len() {
		if a := l.Get(i); a.Kind == "account-change" {
			change = a
		}
	}
	if change == nil || change.Changes.Len() != 8 || change.Decision != "acknowledge" || change.At == "" ||
		change.Changes.Get(0).Type != "add-authority" || change.Changes.Get(0).Kind != "recovery" ||
		change.Changes.Get(8) != nil {
		t.Fatalf("alerts %+v", change)
	}
	o, err := p.app.Overview()
	must(t, err)
	if o.Alerts != l.Len() || o.Alarm {
		t.Fatalf("overview %+v", o)
	}
	must(t, p.app.ResolveAlert(change.ID, "acknowledge"))
	wantCode(t, p.app.ResolveAlert(change.ID, "acknowledge"), vaultapp.CodeNotFound)

	keys := strings.Join(memserver.NewCosigner("w1", false).Keys(), "\n")
	must(t, p.app.SetWitnesses(" "+keys+"\n", 1))
	tr, err := p.app.Transparency()
	must(t, err)
	if !tr.On || tr.Size == 0 || tr.Threshold != 1 || tr.Witnesses.Len() != 1 || tr.Witnesses.Get(0).Name != "w1" || tr.Witnesses.Get(0).Keys != keys ||
		!tr.Witnesses.Get(0).PostQuantum || tr.Generation != 1 ||
		tr.Stale != 1 || tr.Own != "unwitnessed" || tr.Alarm != "" || tr.Conflicts != 0 || tr.Problem != "" {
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

// TestTransparencyAlarm: an alarm, conflicts and fresh witnesses cross the bridge.
func TestTransparencyAlarm(t *testing.T) {
	at := "2026-01-01T00:00:00Z"
	tr := transparency(vaultapp.TransparencyView{On: true, Size: 9, Threshold: 1,
		Witnesses: []vaultapp.WitnessView{{Name: "ab", Size: 7, At: &at}, {Name: "cd", Stale: true, Invalid: true}},
		Alarm:     &vaultapp.TransparencyAlarm{Kind: "conflict", Account: "bob", Size: 9, Other: 4},
		Conflicts: []vaultapp.ConflictView{{Acknowledged: true}, {}}, Own: "contradicted"})
	if tr.Alarm != "conflict" || tr.AlarmAccount != "bob" || tr.AlarmSize != 9 || tr.AlarmOther != 4 || tr.Conflicts != 1 ||
		tr.AllConflicts != 2 || tr.Stale != 1 || tr.Witnesses.Len() != 2 || !tr.Witnesses.Get(1).Stale || !tr.Witnesses.Get(1).Invalid ||
		tr.Witnesses.Get(0).At != "2026-01-01T00:00:00Z" || tr.Witnesses.Get(0).Size != 7 {
		t.Fatalf("transparency %+v", tr)
	}
}
