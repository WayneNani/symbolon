package crypto

import (
	"fmt"
)

// Redacted is what every secret-holding type prints instead of its content.
const Redacted = "[REDACTED]"

// Secret holds secret bytes (keys, seeds, plaintext key material). Printing it with any fmt verb, String or
// GoString yields Redacted. Use the slice directly (b := []byte(s)) where the bytes are really needed.
type Secret []byte

// String returns Redacted.
func (Secret) String() string { return Redacted }

// GoString returns Redacted.
func (Secret) GoString() string { return Redacted }

// Format writes Redacted for every verb, including %x and %v.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// Wipe overwrites the secret with zeros. The Go runtime may have made copies; this is best effort.
func (s Secret) Wipe() { clear(s) }

// clone returns an independent copy of b as a Secret.
func clone(b []byte) Secret { return Secret(append([]byte{}, b...)) }
