package vaultapp

import (
	"context"
	"errors"
	"strconv"

	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Emergency requests in the app (12 EA-20, EA-22, EA-32; OI-316), as the CLI's notices: every online sync asks for them.
// A request against the own account is an alarm until it is over, also one that does not verify, and the user can veto
// it here (EA-21). Setting up, requesting and approving stay with the CLI.

const (
	alertEmergencyRequest    = "emergency-request"
	alertEmergencyUsed       = "emergency-used"
	alertEmergencyTrustee    = "emergency-trustee"
	alertEmergencyMore       = "emergency-more"
	alertEmergencyUnverified = "emergency-unverified"
	alertEmergencyCutOwn     = "emergency-truncated-own"
	alertEmergencyCut        = "emergency-truncated"
	alertEmergencyError      = "emergency-check-failed"

	// decisionVeto vetoes the emergency requests against the own account.
	decisionVeto = "veto"
	// detailUnverified is the Detail of a request against the own account that does not verify.
	detailUnverified = "unverified"
	// maxRequestAlerts is how many requests of one kind are shown one by one; the rest is counted.
	maxRequestAlerts = 8
)

// emergencyState is what the last sync found.
type emergencyState struct {
	sync.EmergencyRequestViews
	err error
}

// checkEmergency asks for the requests against the own account and against accounts it is a trustee of. It never fails
// the sync: the server may also suppress the list.
func (s *session) checkEmergency(ctx context.Context) {
	v, err := s.eng.EmergencyRequests(ctx, s.conn)
	s.alerts.emergency = emergencyState{EmergencyRequestViews: v, err: err}
}

// ownRequests are the open requests against the own account. One that names an authority the log shows removed is over:
// nobody can use it any more.
func (s *session) ownRequests() []sync.EmergencyRequestView {
	var out []sync.EmergencyRequestView
	for _, v := range s.alerts.emergency.Requests {
		if v.Own && openRequest(v) {
			out = append(out, v)
		}
	}
	return out
}

func openRequest(v sync.EmergencyRequestView) bool {
	return !v.Server.Vetoed && !errors.Is(v.Err, emergency.ErrVetoed)
}

// emergencyAlerts are the conditions of the last sync.
func (s *session) emergencyAlerts() []SecurityAlert {
	out := s.activationAlerts()
	var veto *string
	if _, active := s.d.Log().ActiveEmergency(); active && s.writable() == nil {
		veto = ptr(decisionVeto)
	}
	own := s.ownRequests()
	for _, v := range own[:min(len(own), maxRequestAlerts)] {
		a := SecurityAlert{ID: "emergency:" + v.Server.ID.String(), Kind: alertEmergencyRequest, Severity: severityAlarm,
			Name: s.accountName(v.Server.Requester), At: unixISO(v.Server.Created), Decision: veto}
		if v.Err != nil {
			a.Detail = detailUnverified
		}
		out = append(out, a)
	}
	out = append(out, moreRequests("own", severityAlarm, len(own))...)
	var others []sync.EmergencyRequestView
	unverified := 0
	for _, v := range s.alerts.emergency.Requests {
		switch {
		case v.Own || v.Mine || v.Released || !openRequest(v):
		case v.Err != nil:
			unverified++ // counted only: anyone can name this account as a trustee and file requests
		default:
			others = append(others, v)
		}
	}
	for _, v := range others[:min(len(others), maxRequestAlerts)] {
		out = append(out, SecurityAlert{ID: "emergency:" + v.Server.ID.String(), Kind: alertEmergencyTrustee,
			Severity: severityInfo, Name: s.accountName(v.Server.Requester), Detail: s.accountName(v.Server.Owner),
			At: unixISO(v.Seen), Until: unixISO(v.ReleaseAt)})
	}
	out = append(out, moreRequests("trustee", severityInfo, len(others))...)
	if unverified > 0 {
		out = append(out, SecurityAlert{ID: alertEmergencyUnverified, Kind: alertEmergencyUnverified,
			Severity: severityInfo, Detail: strconv.Itoa(unverified)})
	}
	if s.alerts.emergency.OwnTruncated {
		out = append(out, SecurityAlert{ID: alertEmergencyCutOwn, Kind: alertEmergencyCutOwn, Severity: severityWarning})
	}
	if s.alerts.emergency.Truncated {
		out = append(out, SecurityAlert{ID: alertEmergencyCut, Kind: alertEmergencyCut, Severity: severityInfo})
	}
	if err := s.alerts.emergency.err; err != nil {
		out = append(out, SecurityAlert{ID: alertEmergencyError, Kind: alertEmergencyError, Severity: severityWarning,
			Detail: string(codeOf(err))})
	}
	return out
}

// moreRequests counts the requests of one kind ("own" or "trustee") past those shown one by one.
func moreRequests(kind, severity string, n int) []SecurityAlert {
	if n <= maxRequestAlerts {
		return nil
	}
	return []SecurityAlert{{ID: alertEmergencyMore + ":" + kind, Kind: alertEmergencyMore, Severity: severity,
		Name: kind, Detail: strconv.Itoa(n - maxRequestAlerts)}}
}

// activationAlerts warn about every active device that an emergency authority added (AL-11, EA-22): emergency access was
// used. They stay until the device is removed.
func (s *session) activationAlerts() []SecurityAlert {
	l := s.d.Log()
	var out []SecurityAlert
	for _, a := range l.Authorities() {
		if a.Removed {
			continue
		}
		if by, _ := l.Authority(a.AddedBy); by.Kind != logs.AuthorityEmergency { // the log knows who added an authority
			continue
		}
		en, _ := l.Entry(a.Added)
		out = append(out, SecurityAlert{ID: "emergency-used:" + a.ID.String(), Kind: alertEmergencyUsed,
			Severity: severityAlarm, Name: s.authorityName(a), At: unixISO(en.Time)})
	}
	return out
}

// veto vetoes the requests against the own account (12 EA-21, EA-23): it removes the emergency authority and rotates the
// account keys, then vetoes at the server and deletes the setup, and only then re-anchors. A server that refuses the
// veto or the deletion changes nothing about the removal; the error is returned after the re-anchoring.
func (s *session) veto(ctx context.Context) error {
	if err := s.writable(); err != nil {
		return err
	}
	s.syncBeforeRotation(ctx)
	a, active := s.d.Log().ActiveEmergency()
	if !active {
		return CodeInvalid
	}
	own := s.ownRequests()
	out, err := s.d.RemoveAndRotate(logs.ReasonRemoval, s.eng.VaultLog(s.personal()), a.ID)
	if err != nil {
		return err
	}
	return s.rotatePublishThen(ctx, out, func() error {
		var errs []error
		for _, v := range own {
			errs = append(errs, ignoreNotFound(s.conn.VetoEmergencyRequest(ctx, v.Server.ID)))
		}
		return errors.Join(append(errs, ignoreNotFound(s.conn.DeleteEmergencySetup(ctx, a.ID)))...)
	}, a.ID)
}

// ignoreNotFound drops sync.ErrNotFound: what the server no longer has needs no deletion.
func ignoreNotFound(err error) error {
	if errors.Is(err, sync.ErrNotFound) {
		return nil
	}
	return err
}
