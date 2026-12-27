package ctap

import "fmt"

// Error is an error of this package. Messages never contain the PIN or key material.
type Error string

func (e Error) Error() string { return string(e) }

const (
	// ErrUnsupported: this build has no access to security keys (Windows, OI-230; macOS without cgo).
	ErrUnsupported Error = "ctap: security keys are not supported by this build"
	// ErrNoDevice: no FIDO security key is connected (or none is accessible, SK-10).
	ErrNoDevice Error = "ctap: no security key found"
	// ErrNoCredential: none of the connected keys holds one of the account's credentials.
	ErrNoCredential Error = "ctap: no connected security key holds a credential of this account" //nolint:gosec // G101: an error message
	// ErrNoHMACSecret: the key does not support the hmac-secret extension (SK-4 step 4).
	ErrNoHMACSecret Error = "ctap: the security key does not support hmac-secret" //nolint:gosec // G101: an error message
	// ErrNoCredMgmt: the key does not list its passkeys (SK-6a).
	ErrNoCredMgmt Error = "ctap: the security key cannot list its passkeys" //nolint:gosec // G101: an error message
	// ErrNoUV: the key has neither a PIN nor built-in user verification (SK-5).
	ErrNoUV Error = "ctap: the security key has no PIN and no built-in user verification; set a PIN first"
	// ErrPINBlocked: the PIN is blocked; only a reset of the key helps (SK-6).
	ErrPINBlocked Error = "ctap: the PIN of the security key is blocked"
	// ErrPINAuthBlocked: three wrong PINs in a row; the key must be removed and inserted again (SK-6).
	ErrPINAuthBlocked Error = "ctap: too many wrong PINs; remove and insert the security key again"
	// ErrPINPolicy: the PIN has fewer than 4 code points or more than 63 bytes (SK-6).
	ErrPINPolicy Error = "ctap: the PIN must have at least 4 characters and at most 63 bytes"
	// ErrUVBlocked: the built-in user verification is blocked (too many failed attempts).
	ErrUVBlocked Error = "ctap: the built-in user verification of the security key is blocked"
	// ErrExcluded: the key already holds a credential of this account (exclusion list).
	ErrExcluded Error = "ctap: this security key is already registered for the account"
	// ErrDenied: the user did not confirm on the key or the key refused the operation.
	ErrDenied Error = "ctap: the security key refused the operation"
	// ErrTimeout: the key did not answer in time, or the user did not touch it.
	ErrTimeout Error = "ctap: the security key did not answer in time"
	// ErrRPID: the server's options name another relying party (SK-1).
	ErrRPID Error = "ctap: the server names another relying party (RP ID) than this account"
	// ErrOptions: the server's WebAuthn options are malformed or outside the limits.
	ErrOptions Error = "ctap: malformed WebAuthn options"
	// ErrResponse: the key sent a malformed or unexpected response (SK-2, SK-3).
	ErrResponse Error = "ctap: malformed or unexpected response from the security key"
	// ErrCommand: the client refused to send a command outside the allow-list (27 HB-7, 05 SK-6).
	ErrCommand Error = "ctap: command not allowed"
	// ErrDevice: a device descriptor failed the checks of 27 HB-3 (wrapped with the reason).
	ErrDevice Error = "ctap: security key refused"
	// ErrUVEnforced: the key refuses hmac-secret without user verification or verifies anyway (07 KS-14c 2 passed;
	// no touch-only unlock, KS-16).
	ErrUVEnforced Error = "ctap: the security key enforces user verification"
	// ErrCredProtect: the key does not support credProtect or does not confirm the level asked for (spec/16 PQ-1a).
	ErrCredProtect Error = "ctap: the security key does not confirm credential protection level 3" //nolint:gosec // G101: an error message
	// ErrNoUVSeparation: the key returns the same hmac-secret output without user verification (07 KS-14c 2 failed).
	ErrNoUVSeparation Error = "ctap: the security key does not separate outputs with and without user verification"
	// ErrBrokerUnavailable: the FIDO device broker of the desktop Flatpak has no owner and cannot be activated, or
	// does not answer (27 HB-5; wrapped with the reason).
	ErrBrokerUnavailable Error = "ctap: security key broker unavailable"
)

// StatusError is a CTAP2 status code other than CTAP2_OK that this package does not map to an Error.
type StatusError byte

func (s StatusError) Error() string { return fmt.Sprintf("ctap: security key status 0x%02x", byte(s)) }

// CTAPHIDError is a CTAPHID_ERROR code of the transport layer.
type CTAPHIDError byte

func (e CTAPHIDError) Error() string { return fmt.Sprintf("ctap: transport error 0x%02x", byte(e)) }
