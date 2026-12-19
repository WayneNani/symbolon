package crypto

// Error is the type of every error returned by this package. Values are constants, so callers compare them with
// errors.Is or ==. Messages never contain secret material.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

const (
	// ErrKeySize reports a key, seed or secret of the wrong length.
	ErrKeySize Error = "crypto: invalid key size"
	// ErrLabel reports an empty, oversized or reserved label.
	ErrLabel Error = "crypto: invalid label"
	// ErrLength reports a requested output length outside the allowed range.
	ErrLength Error = "crypto: invalid output length"
	// ErrMalformed reports input that is truncated or does not follow the wire format.
	ErrMalformed Error = "crypto: malformed input"
	// ErrTooLarge reports input that exceeds the size limit of its format.
	ErrTooLarge Error = "crypto: input too large"
	// ErrAuth reports a failed CAEAD, MAC or HPKE check: wrong key, label, associated data, modified or truncated
	// ciphertext. CAEADOpen returns it for every failure that depends on the ciphertext (CA-5).
	ErrAuth Error = "crypto: authentication failed"
	// ErrGeneration reports an object (CAEAD or CAEAD-GCM output, signature, bundle, envelope, log entry) of an
	// algorithm generation this client does not implement (spec 01 GN-5). It means "update needed", not that the
	// object is authentic.
	ErrGeneration Error = "crypto: unsupported generation"
	// ErrPublicKey reports a key bundle that fails validation: malformed CBOR or an invalid, non-canonical or
	// small-order public key (BV-5).
	ErrPublicKey Error = "crypto: invalid public key"
	// ErrSignature reports a signature container that does not decode or a signature that does not verify (SG-4).
	ErrSignature Error = "crypto: invalid signature"
	// ErrWrongRecipient reports a signcrypted envelope addressed to someone else.
	ErrWrongRecipient Error = "crypto: envelope addressed to another recipient"
	// ErrWrongSender reports a signcrypted envelope from an unexpected sender.
	ErrWrongSender Error = "crypto: envelope from unexpected sender"
	// ErrWrongContext reports a signcrypted envelope whose ctx differs from the one the caller expects.
	ErrWrongContext Error = "crypto: envelope context mismatch"
	// ErrKeyChanged reports a pinned account that presents a different genesis kid (spec 02, PN-3).
	ErrKeyChanged Error = "crypto: pinned key changed"
	// ErrCodeFormat reports a code that contains invalid characters or has the wrong length.
	ErrCodeFormat Error = "crypto: invalid code format"
	// ErrCodeChecksum reports a code whose checksum does not match (typing error).
	ErrCodeChecksum Error = "crypto: code checksum mismatch"
)
