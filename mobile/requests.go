package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Request links (OI-170, spec/18): a form that somebody without an account fills in; what they send waits in the inbox until
// the user takes it into a vault or discards it. The operations are those of internal/vaultapp.

// RequestLinkDraft is a new request, built with NewRequestLinkDraft and AddField.
type RequestLinkDraft struct{ d vaultapp.RequestLinkDraft }

// NewRequestLinkDraft starts a request for vaultID that expires after expiresHours (1 to 720) and takes at most
// maxSubmissions answers; purpose tells the sender what it is for.
func NewRequestLinkDraft(vaultID, purpose string, expiresHours, maxSubmissions int) *RequestLinkDraft {
	return &RequestLinkDraft{d: vaultapp.RequestLinkDraft{Purpose: purpose, Fields: []vaultapp.RequestFieldDraft{},
		VaultID: vaultID, ExpiresHours: expiresHours, MaxSubmissions: maxSubmissions}}
}

// AddField adds a field the sender fills in; a concealed one is a secret.
func (d *RequestLinkDraft) AddField(name string, concealed bool) {
	d.d.Fields = append(d.d.Fields, vaultapp.RequestFieldDraft{Name: name, Concealed: concealed})
}

// SetPassword protects the form with a password.
func (d *RequestLinkDraft) SetPassword(password string) { d.d.Password = &password }

// SetEmail makes the sender confirm an address with a mailed code ("" or no call: none).
func (d *RequestLinkDraft) SetEmail(address string) { d.d.Email = given(address) }

// CreateRequestLink creates the request and puts its link on the clipboard.
func (x *App) CreateRequestLink(draft *RequestLinkDraft) (*CreatedLink, error) {
	if draft == nil {
		return nil, vaultapp.CodeInvalid
	}
	return createdLink(x.b.CreateRequestLink(draft.d))
}

// RequestLink is a request of the account; Purpose and VaultName are "" when this device cannot read them.
type RequestLink struct {
	ID             string
	State          string
	Purpose        string
	VaultName      string
	ExpiresAt      string
	MaxSubmissions int
	Submissions    int
	// Email, CodesSent and CodeFailures as in ShareLink.
	Email        bool
	CodesSent    int
	CodeFailures int
}

// RequestLinkList is a list of requests.
type RequestLinkList struct{ v []RequestLink }

// Len returns the number of requests.
func (l *RequestLinkList) Len() int { return len(l.v) }

// Get returns request i, nil if i is out of range.
func (l *RequestLinkList) Get(i int) *RequestLink { return get(l.v, i) }

// RequestLinks lists the account's requests.
func (x *App) RequestLinks() (*RequestLinkList, error) {
	ls, err := x.b.ListRequestLinks()
	if err != nil {
		return nil, err
	}
	out := make([]RequestLink, 0, len(ls))
	for _, l := range ls {
		out = append(out, RequestLink{ID: l.ID, State: l.State, Purpose: deref(l.Purpose), VaultName: deref(l.VaultName),
			ExpiresAt: l.ExpiresAt, MaxSubmissions: l.MaxSubmissions, Submissions: l.Submissions, Email: l.Email,
			CodesSent: l.CodesSent, CodeFailures: l.CodeFailures})
	}
	return &RequestLinkList{v: out}, nil
}

// RevokeRequestLink ends a request at the server; what waits in it stays until it is accepted or discarded.
func (x *App) RevokeRequestLink(id string) error { return x.b.RevokeRequestLink(id) }

// Submission is an answer that waits; nobody confirmed who sent it (18 RL-3). Purpose and VaultName are those of its request,
// Writable whether this device may take it. Repeated marks a copy of an earlier answer, Damaged one that does not open.
type Submission struct {
	RequestID  string
	Seq        int
	Purpose    string
	VaultName  string
	Writable   bool
	ReceivedAt string
	Repeated   bool
	Damaged    bool
	fields     []SubmissionField
}

// Len returns the number of fields.
func (s *Submission) Len() int { return len(s.fields) }

// Get returns field i, nil if i is out of range.
func (s *Submission) Get(i int) *SubmissionField { return get(s.fields, i) }

// SubmissionField is a field of an answer; Value is "" for a concealed one (RevealSubmissionValue).
type SubmissionField struct {
	Name      string
	Concealed bool
	Value     string
}

// SubmissionList is a list of answers.
type SubmissionList struct{ v []Submission }

// Len returns the number of answers.
func (l *SubmissionList) Len() int { return len(l.v) }

// Get returns answer i, nil if i is out of range.
func (l *SubmissionList) Get(i int) *Submission { return get(l.v, i) }

// RequestInbox lists the answers that wait.
func (x *App) RequestInbox() (*SubmissionList, error) {
	rs, err := x.b.GetRequestInbox()
	if err != nil {
		return nil, err
	}
	out := &SubmissionList{}
	for _, r := range rs {
		for _, s := range r.Submissions {
			v := Submission{RequestID: r.RequestID, Seq: s.Seq, Purpose: r.Purpose, VaultName: deref(r.VaultName),
				Writable: r.Writable, ReceivedAt: s.ReceivedAt, Repeated: s.DuplicateOf != nil, Damaged: s.Damaged}
			for _, f := range s.Fields {
				v.fields = append(v.fields, SubmissionField{Name: f.Name, Concealed: f.Concealed, Value: deref(f.Value)})
			}
			out.v = append(out.v, v)
		}
	}
	return out, nil
}

// RevealSubmissionValue returns the value of field index of an answer, on an explicit user action.
func (x *App) RevealSubmissionValue(requestID string, seq, index int) (string, error) {
	return x.b.RevealSubmissionValue(requestID, seq, index)
}

// AcceptSubmission takes an answer into the request's vault as a login titled title ("": the purpose) and returns its id.
func (x *App) AcceptSubmission(requestID string, seq int, title string) (string, error) {
	return x.b.AcceptSubmission(requestID, seq, &title)
}

// DiscardSubmission deletes an answer for good.
func (x *App) DiscardSubmission(requestID string, seq int) error {
	return x.b.DiscardSubmission(requestID, seq)
}
