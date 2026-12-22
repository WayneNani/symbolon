package mobile

// A device whose client state is gone, and the confirmation it needs then (07 CS-23, UC-2, 05 §3.1; OI-326).

// StartNewState gives up the missing client state after CodeStateMissing and the user's yes: the next Unlock takes over
// what the server serves now, and the device is unconfirmed until another device confirms it.
func (x *App) StartNewState() error { return x.b.StartNewState() }

// StartConfirmation returns the code the user types on a confirmed device of the account to confirm this one.
func (x *App) StartConfirmation() (string, error) {
	c, err := x.b.StartConfirmation()
	return c.Code, err
}

// AwaitConfirmation waits until the other device confirmed this one, then syncs. CodeCancelled: CancelConfirmation, or
// nobody confirmed within ten minutes.
func (x *App) AwaitConfirmation() error { return x.b.AwaitConfirmation() }

// CancelConfirmation stops a waiting confirmation.
func (x *App) CancelConfirmation() error { return x.b.CancelConfirmation() }
