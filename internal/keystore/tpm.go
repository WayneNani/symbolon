package keystore

// Errors of the TPM2 key store (07 KS-17…KS-25), here so that the app core maps them without linking the TPM client.
const (
	// ErrNoTPM: the machine has no TPM device (/dev/tpmrm0).
	ErrNoTPM Error = "keystore: no TPM 2.0 device (/dev/tpmrm0)"
	// ErrTPMAccess: the TPM device exists but the user may not open it (group tss).
	ErrTPMAccess Error = "keystore: no access to the TPM (/dev/tpmrm0 belongs to group tss)"
	// ErrWrongPIN: the PIN is wrong; the TPM counted the attempt (see WrongPINError).
	ErrWrongPIN Error = "keystore: wrong PIN"
	// ErrLockout: the TPM refuses PIN attempts for now (dictionary-attack lockout).
	ErrLockout Error = "keystore: the TPM refuses PIN attempts for now (too many wrong PINs)"
	// ErrTPMChanged: the TPM was cleared or is another one; the sealed secret is lost.
	ErrTPMChanged Error = "keystore: the TPM was cleared or is not the one the device key was sealed with"
	// ErrNoDA: the TPM's dictionary-attack protection is off, so it would not limit PIN guesses (KS-21).
	ErrNoDA Error = "keystore: the TPM's dictionary-attack protection is off"
	// ErrOwnerPassword: the TPM's owner hierarchy has a password, which the key store does not ask for (KS-18).
	ErrOwnerPassword Error = "keystore: the TPM's owner hierarchy has a password" //nolint:gosec // G101: an error message, no credential
	// ErrPIN: a PIN breaks the rules of KS-19 (see PINError).
	ErrPIN Error = "keystore: the PIN breaks the length rules"
)

// PINStore is a key store that opens with a PIN the user types in the app itself (the TPM2 key store, 07 KS-25).
type PINStore interface {
	// With returns the store in the data directory dir; it takes pin wherever it needs one.
	With(dir string, pin []byte) Store
	// Status reads what the chip says before a PIN is typed. Its errors are those above and ErrUnavailable.
	Status() (PINStatus, error)
	// Hardware reports whether a device whose platform secret is stored in dir under id registers "hardware" (KS-22).
	Hardware(dir, id string) bool
}

// PINStatus is what the user needs to know before typing a PIN.
type PINStatus struct {
	// MinPIN is the least length of a new PIN (KS-19).
	MinPIN int
	// Limited: the chip limits the guesses of a thief (KS-21).
	Limited bool
	// Left is how many wrong PINs the chip still takes before it locks.
	Left int
}
