package mobile

import "strings"

// Emergency access on the phone (12): setting it up and ending it, asking for access as a trustee and approving. The account of
// the owner opens in the desktop app. The operations are those of internal/vaultapp.

// EmergencyView is the emergency access of the account and what it holds for others; Setup is nil without an own one.
// Incomplete: the server lists more than this version reads.
type EmergencyView struct {
	Setup      *EmergencySetup
	Trusts     *EmergencyTrustList
	Requests   *EmergencyRequestList
	Incomplete bool
}

// EmergencySetup is the own emergency access: Threshold of the Trustees (names) open the account together after WaitDays. Until
// it is Ready they do not hold their shares, and FinishEmergency uploads them.
type EmergencySetup struct {
	Trustees  *StringList
	Threshold int
	WaitDays  int
	Ready     bool
}

// EmergencyTrust is an account that chose this one as a trustee; Threshold is 0 if its log could not be checked.
type EmergencyTrust struct {
	AccountID string
	Name      string
	Threshold int
	WaitDays  int
}

// EmergencyTrustList is a list of accounts.
type EmergencyTrustList struct{ v []EmergencyTrust }

// Len returns the number of accounts.
func (l *EmergencyTrustList) Len() int { return len(l.v) }

// Get returns account i, nil if i is out of range.
func (l *EmergencyTrustList) Get(i int) *EmergencyTrust { return get(l.v, i) }

// EmergencyRequest is a request; State is "own" (against this account), "mine" (made by it), "waiting" (until ReleaseAt),
// "ready" (to approve), "released", "unchecked" or "invalid". Seen and ReleaseAt are RFC 3339 times, "" where they do not
// count. Shares of the Needed shares are there for a request of "mine".
type EmergencyRequest struct {
	ID        string
	Hash      string
	State     string
	OwnerID   string
	Owner     string
	Requester string
	Seen      string
	ReleaseAt string
	Shares    int
	Needed    int
}

// EmergencyRequestList is a list of requests.
type EmergencyRequestList struct{ v []EmergencyRequest }

// Len returns the number of requests.
func (l *EmergencyRequestList) Len() int { return len(l.v) }

// Get returns request i, nil if i is out of range.
func (l *EmergencyRequestList) Get(i int) *EmergencyRequest { return get(l.v, i) }

// Emergency returns the emergency access of the account and its requests.
func (x *App) Emergency() (*EmergencyView, error) {
	v, err := x.b.GetEmergency()
	if err != nil {
		return nil, err
	}
	out := &EmergencyView{Trusts: &EmergencyTrustList{}, Requests: &EmergencyRequestList{}, Incomplete: v.Incomplete}
	if s := v.Setup; s != nil {
		out.Setup = &EmergencySetup{Trustees: stringList(s.Trustees), Threshold: s.Threshold, WaitDays: s.WaitDays, Ready: s.Ready}
	}
	for _, t := range v.Trusts {
		out.Trusts.v = append(out.Trusts.v, EmergencyTrust(t))
	}
	for _, r := range v.Requests {
		out.Requests.v = append(out.Requests.v, EmergencyRequest{ID: r.ID, Hash: r.Hash, State: r.State, OwnerID: r.OwnerID, Owner: r.Owner,
			Requester: r.Requester, Seen: deref(r.Seen), ReleaseAt: deref(r.ReleaseAt), Shares: r.Shares, Needed: r.Needed})
	}
	return out, nil
}

// SetupEmergency gives the accounts (ids separated by spaces, compared contacts) a share each: threshold of them together open
// this account, unless it vetoes within days.
func (x *App) SetupEmergency(accountIDs string, threshold, days int) error {
	return x.b.SetupEmergency(strings.Fields(accountIDs), threshold, days)
}

// FinishEmergency uploads the shares of a setup that broke off.
func (x *App) FinishEmergency() error { return x.b.FinishEmergency() }

// RevokeEmergency ends the own emergency access and refuses the open requests; the account keys change.
func (x *App) RevokeEmergency() error { return x.b.RevokeEmergency() }

// RequestEmergency asks for access to the account of an owner that chose this account as a trustee.
func (x *App) RequestEmergency(ownerID string) error { return x.b.RequestEmergency(ownerID) }

// ApproveEmergency releases the own share for the request that the user saw with this hash; "changed" if it is another one now.
func (x *App) ApproveEmergency(requestID, hash string) error {
	return x.b.ApproveEmergency(requestID, hash)
}
