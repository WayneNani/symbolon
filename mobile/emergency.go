package mobile

import "strings"

// Emergency access on the phone (12): setting it up and ending it, asking for access as a trustee and approving. The account of
// the owner opens in the desktop app. The operations are those of internal/vaultapp.

// Emergency returns the emergency access of the account and its requests.
func (x *App) Emergency() (string, error) { return asJSON(x.b.GetEmergency()) }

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
