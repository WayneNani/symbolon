package vaultapp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Security alerts of the app (OI-75, OI-203, OI-151): what the CLI prints as notices on every run, kept in a
// notification area until it is resolved. Two kinds:
//
//   - Conditions are derived from the validated state on every call and end only with their cause: a transparency
//     alarm (20 TL-7), unacknowledged conflicts, stale witnesses and an unwitnessed own leaf (TL-9), devices whose
//     gossip is not seen (07 XC-4), open access and break-glass requests (15 BG-6), failed access follow-ups, sign-ins
//     at the server that the account log does not list (05 RV-8, registrations.go) and emergency requests (12 EA-22,
//     emergency.go). No call hides them; the user may end such a sign-in (decision "end") and veto an emergency request
//     (decision "veto"), which ends the cause. The transparency alarm and the conflicts are resolved only by the user's acknowledgement of
//     TL-7 (decision "accept"), which drops the view and scans again: an alarm the new scan finds stays.
//   - Events are resolved by the user's explicit acknowledgement (decision "acknowledge"): changes of the account log
//     signed by another authority (AL-11: authorities added or removed, rotations, credentials, the minimum version,
//     fork resolutions) and the access follow-ups this device performed (a break-glass release, BG-5; an expired
//     grant revoked, TG-6). Acknowledged changes are kept in the file `alerts` beside the device record, sealed under
//     K_state like the settings (07 CS-2); changes signed by this device alone are its own and not shown.
//
// A file that does not open, decode or validate is replaced as if it were missing: every change since this device
// joined is shown again (failing towards more alerts, never fewer).

const (
	fileAlerts     = "alerts"
	alertsVersion  = 1
	maxAlertEvents = 64
	maxAcked       = 4096
	alertsMaxBytes = 128 << 10
	// maxHistory bounds the security history of the report (SecurityReport.Events).
	maxHistory = 50
)

// Alert kinds, severities and decisions (SecurityAlert in ui/src/backend/types.ts).
const (
	alertTlogAlarm     = "transparency-alarm"
	alertTlogConflicts = "transparency-conflicts"
	alertWitnessStale  = "witness-stale"
	alertOwnUnwitness  = "own-unwitnessed"
	alertAccountChange = "account-change"
	alertDeviceUnseen  = "device-unseen"
	alertBreakGlass    = "breakglass-request"
	alertAccessRequest = "access-request"
	alertFollowupError = "access-check-failed"
	alertReleased      = "breakglass-released"
	alertGrantExpired  = "grant-expired"
	alertRotationOpen  = "rotation-pending"
	alertKeyConflict   = "key-conflict"
	// alertContested: other members' devices keep changing a vault, so that a step of this device there never came to its
	// end (05 RV-9, sync.RaceError); Name lists the accounts.
	alertContested = "contested"
	// alertOrgInvited: the server says that the account is only invited to an org again whose log this device knows
	// (05 SH-3, sync.ErrInvited); Name is the org.
	alertOrgInvited = "org-invited"

	severityAlarm   = "alarm"
	severityWarning = "warning"
	severityInfo    = "info"

	decisionAccept      = "accept"
	decisionAcknowledge = "acknowledge"
)

// notifyTypes are the account-log entry types of AL-11 (as core/sync's notices).
var notifyTypes = []string{logs.TypeAddAuthority, logs.TypeRemoveAuthority, logs.TypeRotate, logs.TypeAddCredential,
	logs.TypeSetMinVersion, logs.TypeResolveFork}

// SecurityAlert is an entry of the notification area.
type SecurityAlert struct {
	ID string `json:"id"`
	// Kind is one of the alert kinds above.
	Kind string `json:"kind"`
	// Severity is "alarm", "warning" or "info".
	Severity string `json:"severity"`
	// Name names who or what the alert is about: the signing devices of an account change, a device, an account, a
	// witness's kid or the account an alarm concerns ("" for an alarm about the tree).
	Name string `json:"name"`
	// Vault is the vault of an access alert, null otherwise.
	Vault *string `json:"vault"`
	// Detail is the alarm kind, the number of conflicts or of further requests, the reason of a request, the kind of a
	// sign-in ("device", "passkey", "recovery", "emergency", "credential"), "unverified" for an emergency request that
	// does not verify, the owner's name for a request to a trustee, which items of a contradicting vault are in doubt
	// (stopped.go), why the changes of a vault do not validate (broken.go), or the error code; "" otherwise.
	Detail string `json:"detail"`
	// Changes are the account-log entries of an account change, in log order; empty otherwise.
	Changes []AccountChange `json:"changes"`
	// At is when it happened or was first seen, null when unknown.
	At *string `json:"at"`
	// Until is the end of a released access or the earliest release of a break-glass or emergency request, null
	// otherwise.
	Until *string `json:"until"`
	// Own and Named are, for a vault that contradicts its log, the last change of the vault that this device accepted and
	// the one that the log names, as number and short hash ("" for none); null otherwise. Entries are the titles of the
	// items in doubt.
	Own     *string  `json:"own"`
	Named   *string  `json:"named"`
	Entries []string `json:"entries"`
	// Request is the open request of an access alert (GrantRequest, DenyRequest, EndBreakGlass); null otherwise.
	Request *AccessRequest `json:"request"`
	// Decision is the decision that resolves the alert ("accept", "acknowledge", "end", "veto" or "complete"); null for a
	// condition that ends only with its cause.
	Decision *string `json:"decision"`
}

// AccountChange is one entry of an account change.
type AccountChange struct {
	Seq  uint64 `json:"seq"`
	Type string `json:"type"`
	// Subject names the authority an entry adds or removes, "" for other entries.
	Subject string `json:"subject"`
	// Kind is the kind of that authority ("device", "passkey", "recovery", "emergency"), "" for other entries.
	Kind string `json:"kind"`
}

// alertsWire is the content of the alerts file.
type alertsWire struct {
	V uint64 `cbor:"v"`
	// Mark: account-log entries below it are acknowledged or older than this device.
	Mark uint64 `cbor:"mark"`
	// Acked are acknowledged entries at or above Mark, ascending.
	Acked []uint64 `cbor:"acked"`
	// Events are this device's access follow-ups to show until acknowledged, oldest first.
	Events []alertEvent `cbor:"events"`
}

// alertEvent is an access follow-up this device performed.
type alertEvent struct {
	Kind    string  `cbor:"kind"`
	Vault   logs.ID `cbor:"vault"`
	Account logs.ID `cbor:"account"`
	Until   uint64  `cbor:"until"`
	At      uint64  `cbor:"at"`
}

func (e alertEvent) id() string {
	return fmt.Sprintf("event:%s:%s:%s:%d", e.Kind, e.Vault, e.Account, e.At)
}

// alertState is the opened alerts file and what the last online sync found.
type alertState struct {
	w alertsWire
	// access is the outcome of the last access follow-ups; tlogErr the failure of the last transparency scan.
	access  []devicelayer.AccessResult
	tlogErr error
	// settle holds, per vault of the last sync, why a removal is not complete (devicelayer.SettleVault).
	settle []settleFailure
	// forks are the logs of vaults and orgs whose fork the last sync met (logfork.go).
	forks []logs.LogID
	// behind: in a vault the server ends before what this device validated there (fork.go).
	behind bool
	// invited are the orgs that wait for the admission of the account (devicelayer.ResumeOrgAnchors).
	invited []devicelayer.Org
	// registrations and emergency are the outcomes of the last comparisons (registrations.go, emergency.go).
	registrations registrationState
	emergency     emergencyState
	// scanned: the tree was scanned in this session (the own verdict of the transparency view needs a scan).
	scanned bool
}

// settleFailure is what a sync could not complete in a vault (05 RV-7, 03 AN-2).
type settleFailure struct {
	vault logs.ID
	err   error
	// unsynced: the vault could not be read at all. It is shown only while it lacks the re-anchoring after a rotation of
	// the own account; the sync status lists every such vault.
	unsynced bool
}

// loadAlerts opens the alerts file; a missing file or one that does not open, decode or validate starts at the entry
// after the one that added this device.
func (s *session) loadAlerts() {
	s.alerts.w = alertsWire{V: alertsVersion, Mark: s.joined(), Acked: []uint64{}, Events: []alertEvent{}}
	var w alertsWire
	if s.loadFile(fileAlerts, alertsMaxBytes, &w) != nil {
		return
	}
	if !validAlerts(w) {
		return
	}
	s.alerts.w = w
}

// validAlerts checks the bounds and the order of a decoded alerts file.
func validAlerts(w alertsWire) bool {
	if w.V != alertsVersion {
		return false
	}
	if len(w.Acked) > maxAcked {
		return false
	}
	if len(w.Events) > maxAlertEvents {
		return false
	}
	prev := w.Mark
	for i, seq := range w.Acked {
		if seq < prev {
			return false
		}
		if i > 0 {
			if seq == prev {
				return false
			}
		}
		prev = seq
	}
	return true
}

// joined is the account-log position after the entry that added this device (0 for the genesis device).
func (s *session) joined() uint64 {
	a, ok := s.d.Log().Authority(s.d.Authority())
	if !ok {
		return 0
	}
	if a.Added == 0 {
		return 0
	}
	return a.Added + 1
}

// saveAlerts writes the alerts file.
func (s *session) saveAlerts() error { return s.saveFile(fileAlerts, s.alerts.w) }

// logChange is an AL-11 entry of the account log with its signers.
type logChange struct {
	seq     uint64
	at      uint64
	typ     string
	signers []logs.ID
}

// logChanges returns the entries of a version l of the account log from position from on, those of the given types or all.
func logChanges(l *logs.AccountLog, from uint64, types ...string) []logChange {
	var out []logChange
	for seq := from; seq < l.Len(); seq++ {
		en, _ := l.Entry(seq)
		if len(types) > 0 && !slices.Contains(types, en.Type) {
			continue
		}
		c := logChange{seq: seq, at: en.Time, typ: en.Type}
		for _, sig := range en.Sigs {
			if a, ok := l.ActiveAt(sig.Kid, "", seq-1); ok {
				c.signers = append(c.signers, a.ID)
			}
		}
		out = append(out, c)
	}
	return out
}

// own reports whether this device alone signed a change.
func (s *session) own(c logChange) bool {
	if len(c.signers) != 1 {
		return false
	}
	return c.signers[0] == s.d.Authority()
}

// pendingChanges are the changes of other authorities that wait for an acknowledgement, grouped into runs of
// consecutive changes with the same signers.
func (s *session) pendingChanges() [][]logChange {
	var groups [][]logChange
	for _, c := range logChanges(s.d.Log(), s.alerts.w.Mark, notifyTypes...) {
		if s.own(c) {
			continue
		}
		if slices.Contains(s.alerts.w.Acked, c.seq) {
			continue
		}
		n := len(groups)
		if n > 0 {
			if slices.Equal(groups[n-1][0].signers, c.signers) {
				groups[n-1] = append(groups[n-1], c)
				continue
			}
		}
		groups = append(groups, []logChange{c})
	}
	return groups
}

func changeID(g []logChange) string {
	return fmt.Sprintf("account:%d:%d", g[0].seq, g[len(g)-1].seq)
}

// subject returns the authority an add-authority or remove-authority entry of l names.
func subject(l *logs.AccountLog, c logChange) (*logs.Authority, bool) {
	for _, a := range l.Authorities() {
		switch c.typ {
		case logs.TypeAddAuthority:
			if a.Added == c.seq {
				return a, true
			}
		case logs.TypeRemoveAuthority:
			if a.RemovedAt == c.seq { // 0 for an active authority; a removal is never the genesis
				return a, true
			}
		}
	}
	return nil, false
}

// changeView describes one change of the account log.
func (s *session) changeView(c logChange) AccountChange {
	v := AccountChange{Seq: c.seq, Type: c.typ}
	if a, ok := subject(s.d.Log(), c); ok {
		v.Subject, v.Kind = s.authorityName(a), string(a.Kind)
	}
	return v
}

// signerNames names the signers of a change of l.
func signerNames(l *logs.AccountLog, ids []logs.ID, name func(*logs.Authority) string) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		a, _ := l.Authority(id) // signers are authorities of the log (ActiveAt)
		names = append(names, name(a))
	}
	return strings.Join(names, ", ")
}

// alertList collects every alert, alarms first.
func (s *session) alertList() []SecurityAlert {
	if s.before != nil {
		return s.before.alerts
	}
	var out []SecurityAlert
	out = append(out, s.transparencyAlerts()...)
	out = append(out, s.faultAlerts()...)
	for _, g := range s.pendingChanges() {
		a := SecurityAlert{ID: changeID(g), Kind: alertAccountChange, Severity: severityWarning,
			Name: signerNames(s.d.Log(), g[0].signers, s.authorityName), At: unixISO(g[len(g)-1].at), Decision: ptr(decisionAcknowledge)}
		for _, c := range g {
			a.Changes = append(a.Changes, s.changeView(c))
		}
		out = append(out, a)
	}
	for _, e := range s.alerts.w.Events {
		severity := severityWarning
		if e.Kind == alertGrantExpired {
			severity = severityInfo
		}
		if e.Kind == alertKeyConflict {
			severity = severityAlarm
		}
		out = append(out, SecurityAlert{ID: e.id(), Kind: e.Kind, Severity: severity, Name: s.accountName(e.Account),
			Vault: s.vaultName(e.Vault), At: unixISO(e.At), Until: unixISO(e.Until), Decision: ptr(decisionAcknowledge)})
	}
	out = append(out, s.emergencyAlerts()...)
	out = append(out, s.registrationAlerts()...)
	out = append(out, s.accessAlerts()...)
	out = append(out, s.contradictionAlerts()...)
	out = append(out, s.settleAlerts()...)
	for _, o := range s.alerts.invited {
		out = append(out, SecurityAlert{ID: "org-invited:" + o.ID.String(), Kind: alertOrgInvited, Severity: severityWarning,
			Name: o.Name})
	}
	for _, id := range s.eng.Unseen() {
		a, _ := s.d.Log().Authority(id) // Unseen lists active authorities of the log
		out = append(out, SecurityAlert{ID: "unseen:" + id.String(), Kind: alertDeviceUnseen, Severity: severityWarning,
			Name: s.authorityName(a)})
	}
	for i := range out {
		if out[i].Changes == nil {
			out[i].Changes = []AccountChange{}
		}
		if out[i].Entries == nil {
			out[i].Entries = []string{}
		}
	}
	slices.SortStableFunc(out, func(a, b SecurityAlert) int { return cmp.Compare(rank(a.Severity), rank(b.Severity)) })
	return out
}

func rank(severity string) int {
	switch severity {
	case severityAlarm:
		return 0
	case severityWarning:
		return 1
	}
	return 2
}

// transparencyAlerts are the conditions of the transparency view (20 TL-7, TL-9).
func (s *session) transparencyAlerts() []SecurityAlert {
	st := s.eng.Transparency()
	var out []SecurityAlert
	if st.Alarm != nil {
		out = append(out, SecurityAlert{ID: alertTlogAlarm, Kind: alertTlogAlarm, Severity: severityAlarm,
			Name: s.tagName(st.Alarm.Tag), Detail: st.Alarm.Kind, At: unixISO(st.Alarm.At), Decision: ptr(decisionAccept)})
	}
	if n := unacknowledged(st.Conflicts); n > 0 {
		out = append(out, SecurityAlert{ID: alertTlogConflicts, Kind: alertTlogConflicts, Severity: severityWarning,
			Detail: strconv.Itoa(n), Decision: ptr(decisionAccept)})
	}
	for _, w := range st.Witnesses {
		if !w.Stale {
			continue
		}
		out = append(out, SecurityAlert{ID: "witness:" + w.Name(), Kind: alertWitnessStale,
			Severity: severityWarning, Name: w.Name(), At: unixISO(w.Time)})
	}
	if st.OwnStale {
		out = append(out, SecurityAlert{ID: alertOwnUnwitness, Kind: alertOwnUnwitness, Severity: severityWarning})
	}
	return out
}

func unacknowledged(cs []sync.ConflictStatus) int {
	n := 0
	for _, c := range cs {
		if !c.Acknowledged {
			n++
		}
	}
	return n
}

// tagName names the account of a transparency tag: "" for none (an alarm about the tree), the own handle, a
// contact's name, or the tag's first 8 hex digits.
func (s *session) tagName(tag *tlog.Hash) string {
	if tag == nil {
		return ""
	}
	if *tag == tlog.Tag(s.d.Log().Account()) {
		return s.rec.Handle
	}
	for _, r := range s.records(devicelayer.TagContact) {
		id, ok := r.ID(devicelayer.LabelAccount)
		if !ok {
			continue
		}
		if *tag == tlog.Tag(id) {
			return r.Name
		}
	}
	return fmt.Sprintf("%x", tag[:4])
}

// accessAlerts are the open requests and the failures of the last access follow-ups (15 BG-6, AR-5, TG-6).
func (s *session) accessAlerts() []SecurityAlert {
	var out []SecurityAlert
	for _, r := range s.alerts.access {
		vault := s.vaultName(r.Vault)
		for k, err := range []error{r.ExpireErr, r.ReleaseErr, r.ListErr} {
			if err == nil {
				continue
			}
			out = append(out, SecurityAlert{ID: fmt.Sprintf("followup:%s:%d", r.Vault, k), Kind: alertFollowupError,
				Severity: severityWarning, Vault: vault, Detail: string(codeOf(err))})
		}
		for _, v := range slices.Concat(r.Open, r.Unmatched) {
			a := SecurityAlert{ID: fmt.Sprintf("request:%s:%s", r.Vault, v.Server.ID), Kind: alertAccessRequest,
				Severity: severityInfo, Name: s.personName(v.Request.Requester.Account), Vault: vault,
				Detail: text.Display(v.Request.Reason), At: unixISO(v.Server.Created), Request: s.accessRequest(r.Vault, v)}
			if v.Request.Mode == access.ModeBreakGlass {
				a.Kind, a.Severity, a.At, a.Until = alertBreakGlass, severityAlarm, unixISO(v.Seen), unixISO(v.ReleaseAt)
			}
			out = append(out, a)
		}
	}
	return out
}

// settleAlerts are the vaults whose last removal is not complete: the key was not changed yet (05 RV-7, also after a
// device was removed from the account, 03 AN-2), by this device or by the admin who has to, or another step failed,
// which the next sync tries again.
func (s *session) settleAlerts() []SecurityAlert {
	var out []SecurityAlert
	for _, f := range s.alerts.settle {
		owed, key := s.layer().OwesAnchor(f.vault)
		pending, own := s.eng.OwesRotation(f.vault)
		if errors.Is(f.err, devicelayer.ErrWaitsForRelease) {
			out = append(out, s.waitsAlert(f.vault))
			continue
		}
		if devicelayer.Damaged(f.err) {
			// After a restart the log cannot be read before the own anchor: only the error tells that a step is owed.
			failed := errors.Is(f.err, sync.ErrBrokenHeads)
			out = append(out, s.brokenAlert(f, slices.Contains([]bool{key, own, failed}, true)))
			continue
		}
		if f.unsynced && !owed {
			continue
		}
		a := SecurityAlert{ID: "settle:" + f.vault.String(), Kind: alertRotationOpen, Severity: severityWarning,
			Vault: s.anchorName(f.vault)}
		if who := racers(f.err); who != nil {
			a.Kind, a.Name = alertContested, s.personNames(who)
		} else if !pending && !key {
			a.Kind, a.Detail = alertFollowupError, string(codeOf(f.err))
		}
		out = append(out, a)
	}
	return out
}

// owes keeps the failed sync of a vault for the notification area (settleAlerts).
func (s *session) owes(vault logs.ID, err error) {
	s.alerts.settle = append(s.alerts.settle, settleFailure{vault: vault, err: err, unsynced: true})
}

// anchorName names a vault of the account, also one whose last sync failed; nil for any other.
func (s *session) anchorName(vault logs.ID) *string {
	for _, v := range s.anchorVaults() {
		if v.ID == vault {
			return ptr(v.Name)
		}
	}
	return s.vaultName(vault)
}

// settle completes what earlier operations left open in a synced vault (devicelayer AnchorOwed, SettleVault) and keeps
// a failure for the notification area.
func (s *session) settle(ctx context.Context, l *devicelayer.Session, vault logs.ID) {
	err := l.AnchorOwed(ctx, vault)
	if err == nil {
		err = l.SettleVault(ctx, vault)
	}
	if err != nil {
		s.alerts.settle = append(s.alerts.settle, settleFailure{vault: vault, err: err})
	}
}

// keyConflicts keeps an alert for every account, org or machine for which another device's handover holds another key
// than this device (07 HO-2, HO-3), until the user acknowledges it.
func (s *session) keyConflicts(ids []logs.ID) error {
	if len(ids) == 0 {
		return nil
	}
	for _, id := range ids {
		s.addEvent(alertEvent{Kind: alertKeyConflict, Account: id, At: s.app.now()})
	}
	return s.saveAlerts()
}

// unixISO renders a Unix time; 0 is unknown (null).
func unixISO(t uint64) *string {
	if t == 0 {
		return nil
	}
	return ptr(iso(time.Unix(int64(min(t, maxExpiry)), 0)))
}

// recordFollowups keeps the outcome of the access follow-ups of a sync: the failures and open requests until the
// next sync, the releases and revocations this device performed until the user acknowledges them.
func (s *session) recordFollowups(res []devicelayer.AccessResult) error {
	s.alerts.access = res
	now := s.app.now()
	var events []alertEvent
	for _, r := range res {
		for _, id := range r.Expired {
			events = append(events, alertEvent{Kind: alertGrantExpired, Vault: r.Vault, Account: id, At: now})
		}
		for _, rel := range r.Released {
			events = append(events, alertEvent{Kind: alertReleased, Vault: r.Vault, Account: rel.Responder,
				Until: rel.Until, At: now})
		}
	}
	if len(events) == 0 {
		return nil
	}
	for _, e := range events {
		s.addEvent(e)
	}
	return s.saveAlerts()
}

// addEvent keeps an event; past maxAlertEvents the oldest goes.
func (s *session) addEvent(e alertEvent) {
	s.alerts.w.Events = append(s.alerts.w.Events, e)
	if len(s.alerts.w.Events) > maxAlertEvents {
		s.alerts.w.Events = s.alerts.w.Events[1:]
	}
}

// resolveAlert applies the user's decision to the alert with id as the notification area showed it.
func (s *session) resolveAlert(ctx context.Context, id, decision string) error {
	for _, a := range s.alertList() {
		if a.ID != id {
			continue
		}
		if a.Decision == nil {
			return CodeInvalid // a condition ends only with its cause
		}
		if *a.Decision != decision {
			return CodeInvalid
		}
		switch decision {
		case decisionAccept:
			return s.acceptTransparency(ctx)
		case decisionEnd:
			return s.endRegistration(ctx, id)
		case decisionVeto:
			return s.veto(ctx)
		case decisionComplete:
			return s.completeKeyChange(ctx, id)
		}
		return s.acknowledge(id)
	}
	return CodeNotFound
}

// acknowledge records the acknowledgement of an account change or an event.
func (s *session) acknowledge(id string) error {
	w := &s.alerts.w
	if i := slices.IndexFunc(w.Events, func(e alertEvent) bool { return e.id() == id }); i >= 0 {
		w.Events = slices.Delete(w.Events, i, i+1)
		return s.saveAlerts()
	}
	for _, g := range s.pendingChanges() {
		if changeID(g) != id {
			continue
		}
		for _, c := range g {
			w.Acked = append(w.Acked, c.seq)
		}
		slices.Sort(w.Acked)
		s.compact()
		return s.saveAlerts()
	}
	return CodeNotFound // resolveAlert found it in the list
}

// compact moves the mark to the first pending change and drops the acknowledged changes below it.
func (s *session) compact() {
	w := &s.alerts.w
	mark := s.d.Log().Len()
	if g := s.pendingChanges(); len(g) > 0 {
		mark = g[0][0].seq
	}
	w.Mark = mark
	w.Acked = slices.DeleteFunc(w.Acked, func(seq uint64) bool { return seq < mark })
	if len(w.Acked) > maxAcked {
		w.Acked = w.Acked[len(w.Acked)-maxAcked:]
	}
}

// securityHistory is the security history of the report: the AL-11 entries since this device joined, newest first; isNew
// marks those that wait for an acknowledgement.
func (s *session) securityHistory() []SecurityEvent {
	pending := map[uint64]bool{}
	for _, g := range s.pendingChanges() {
		for _, c := range g {
			pending[c.seq] = true
		}
	}
	all := logChanges(s.d.Log(), s.joined(), notifyTypes...)
	out := []SecurityEvent{}
	for i := len(all) - 1; i >= 0; i-- {
		if len(out) == maxHistory {
			break
		}
		c := all[i]
		v := s.changeView(c)
		subject := v.Subject
		if subject == "" {
			subject = signerNames(s.d.Log(), c.signers, s.authorityName)
		}
		out = append(out, SecurityEvent{ID: strconv.FormatUint(c.seq, 10), Kind: c.typ, AuthorityKind: v.Kind,
			Subject: subject, At: derefISO(unixISO(c.at)), IsNew: pending[c.seq]})
	}
	return out
}

func derefISO(p *string) string {
	if p == nil {
		return iso(time.Unix(0, 0))
	}
	return *p
}

// GetAlerts returns the notification area: alarms first, then warnings and notes.
func (b *Bindings) GetAlerts() ([]SecurityAlert, error) {
	return on(b, func(_ context.Context, s *session) ([]SecurityAlert, error) { return s.alertList(), nil })
}
