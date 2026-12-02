package mobile

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/internal/vaultapp"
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
	if change == nil || change.Changes.Len() != 8 || change.Decision != "acknowledge" || change.At == "" {
		t.Fatalf("alerts %+v", change)
	}
	o, err := p.app.Overview()
	must(t, err)
	if o.Alerts != l.Len() || o.Alarm {
		t.Fatalf("overview %+v", o)
	}
	must(t, p.app.ResolveAlert(change.ID, "acknowledge"))
	wantCode(t, p.app.ResolveAlert(change.ID, "acknowledge"), CodeNotFound)

	kid := strings.Repeat("cd", 32)
	must(t, p.app.SetWitnesses(" "+kid+"\n", 1))
	tr, err := p.app.Transparency()
	must(t, err)
	if !tr.On || tr.Size == 0 || tr.Threshold != 1 || tr.Witnesses.Len() != 1 || tr.Witnesses.Get(0) != kid ||
		tr.Stale != 1 || tr.Own != "unwitnessed" || tr.Alarm != "" || tr.Conflicts != 0 || tr.Problem != "" {
		t.Fatalf("transparency %+v", tr)
	}
	wantCode(t, p.app.SetWitnesses("zz", 1), CodeInvalid)
	must(t, p.app.SetWitnesses("", 0))

	p.app.Lock()
	_, err = p.app.Alerts()
	wantCode(t, err, CodeLocked)
	_, err = p.app.Transparency()
	wantCode(t, err, CodeLocked)
}

// TestTransparencyAlarm: an alarm, conflicts and fresh witnesses cross the bridge.
func TestTransparencyAlarm(t *testing.T) {
	tr := transparency(vaultapp.TransparencyView{On: true, Size: 9, Threshold: 1,
		Witnesses: []vaultapp.WitnessView{{Kid: "ab"}, {Kid: "cd", Stale: true}},
		Alarm:     &vaultapp.TransparencyAlarm{Kind: "conflict", Account: "bob"},
		Conflicts: []vaultapp.ConflictView{{Acknowledged: true}, {}}, Own: "contradicted"})
	if tr.Alarm != "conflict" || tr.AlarmAccount != "bob" || tr.Conflicts != 1 || tr.Stale != 1 || tr.Witnesses.Len() != 2 {
		t.Fatalf("transparency %+v", tr)
	}
}
