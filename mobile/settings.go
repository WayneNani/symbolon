package mobile

// Device-local settings and the security report (OI-89), as in the desktop app (internal/vaultapp settings.go,
// report.go). The mobile app has no breach check (no client for it): the report says "off".

// Settings returns the device-local settings.
func (x *App) Settings() (string, error) { return asJSON(x.b.GetSettings()) }

// SetSettings stores and applies the minutes without a call until the idle lock (1…60) and the seconds until a copied value
// is cleared (10…120); CodeInvalid out of bounds.
func (x *App) SetSettings(idleLockMinutes, clipboardSeconds int) error {
	s, err := x.b.GetSettings()
	if err != nil {
		return err
	}
	s.IdleLockMinutes, s.ClipboardSeconds = idleLockMinutes, clipboardSeconds
	return x.b.SetSettings(s)
}

// SecurityReport returns the security report (spec/10): counts, findings, the devices and passkeys of the account and its
// recovery codes.
func (x *App) SecurityReport() (string, error) { return asJSON(x.b.GetSecurityReport()) }

// SignInPlaces lists where the ways to sign in outside an item are (04 IT-16), with the logins that depend on each place.
// Reading them from a security key is part of the desktop app only.
func (x *App) SignInPlaces() (string, error) { return asJSON(x.b.GetSignInPlaces()) }
