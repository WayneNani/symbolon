package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Request links (OI-170, spec/18): a form that somebody without an account fills in; what they send waits in the inbox until
// the user takes it into a vault or discards it. The operations are those of internal/vaultapp.

// CreateRequestLink creates the request of a draft (vaultapp.RequestLinkDraft) and puts its link on the clipboard; password as
// for CreateShareLink.
func (x *App) CreateRequestLink(draft, password string) (string, error) {
	d, err := fromJSON[vaultapp.RequestLinkDraft](draft)
	if err != nil {
		return "", err
	}
	d.Password = &password
	return asJSON(x.b.CreateRequestLink(d))
}

// RequestLinks lists the account's requests.
func (x *App) RequestLinks() (string, error) { return asJSON(x.b.ListRequestLinks()) }

// RevokeRequestLink ends a request at the server; what waits in it stays until it is accepted or discarded.
func (x *App) RevokeRequestLink(id string) error { return x.b.RevokeRequestLink(id) }

// RequestInbox lists the answers that wait, by request and without concealed values (RevealSubmissionValue); nobody confirmed
// who sent them (18 RL-3).
func (x *App) RequestInbox() (string, error) { return asJSON(x.b.GetRequestInbox()) }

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
