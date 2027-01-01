package mobile

// The result types of the surface whose values are secret, or that the app reads before it holds an account: gobind translates
// structs with exported fields of simple types. Every other result is a JSON document (json.go). Optional values are "" when
// absent.

// Setup reports whether this installation holds a device.
type Setup struct {
	// Kind is "ready" (a device exists), "new" (no device yet) or "pairing" (a pairing waits for the other device).
	Kind string
	// KeyStore is the key store of the device or the one a new device would use.
	KeyStore string
	// Code is the pairing code while Kind is "pairing".
	Code string
}

// TotpCode is the current TOTP code of an item.
type TotpCode struct {
	Code   string
	Period int64
	// ValidUntil is the end of the code's period in Unix milliseconds.
	ValidUntil int64
}

// Login is the credential of the login the user picked for autofill.
type Login struct {
	Username string
	Password string
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
