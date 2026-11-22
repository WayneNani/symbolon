package items

import "bytes"

// Padding (IT-2, AT-2).
const (
	// MaxPadded is the largest padded item plaintext and the largest attachment chunk payload (1 MiB).
	MaxPadded = 1 << 20
	// MaxPlain is the largest item plaintext (1 MiB − 1); larger data belongs in attachments.
	MaxPlain = MaxPadded - 1
	// padStep is the size-class step above 16 KiB.
	padStep = 16 << 10
	// minAttachmentClass is the smallest padded size of a last attachment chunk.
	minAttachmentClass = 4 << 10
	// padMarker is the byte that ends the data before the zero padding.
	padMarker = 0x80
)

// smallClass reports whether n is one of the item size classes up to 16 KiB.
func smallClass(n int) bool {
	switch n {
	case 256, 1 << 10, 4 << 10, padStep:
		return true
	}
	return false
}

// itemClass returns the smallest item size class (IT-2) that holds n bytes: 256 B, 1 KiB, 4 KiB, 16 KiB, then
// multiples of 16 KiB. n must be at most MaxPadded.
func itemClass(n int) int {
	for c := 256; c < padStep; c <<= 2 {
		if n <= c {
			return c
		}
	}
	return (n + padStep - 1) / padStep * padStep
}

// isItemClass reports whether n is an item size class.
func isItemClass(n int) bool {
	if n > MaxPadded {
		return false
	}
	if n <= padStep {
		return smallClass(n)
	}
	return n%padStep == 0
}

// attachmentClass returns the smallest power of two that is ≥ n and ≥ 4 KiB (AT-2). n must be at most MaxPadded.
func attachmentClass(n int) int {
	c := minAttachmentClass
	for c < n {
		c <<= 1
	}
	return c
}

// isAttachmentClass reports whether n is a padded size of a last attachment chunk.
func isAttachmentClass(n int) bool {
	for c := minAttachmentClass; c <= MaxPadded; c <<= 1 {
		if n == c {
			return true
		}
	}
	return false
}

// padTo returns x ‖ 0x80 ‖ 0x00… of total length size; size must exceed len(x).
func padTo(x []byte, size int) []byte {
	out := make([]byte, size)
	copy(out, x)
	out[len(x)] = padMarker
	return out
}

// unpad strips the zero bytes at the end of p and the single 0x80 before them (IT-2).
func unpad(p []byte) ([]byte, error) {
	t := bytes.TrimRight(p, "\x00")
	if len(t) == 0 {
		return nil, ErrIntegrity
	}
	if t[len(t)-1] != padMarker {
		return nil, ErrIntegrity
	}
	return t[:len(t)-1], nil
}

// Pad pads an item plaintext to its size class (IT-2). Plaintexts longer than MaxPlain are rejected (ErrInvalid).
func Pad(x []byte) ([]byte, error) {
	if len(x) > MaxPlain {
		return nil, ErrInvalid
	}
	return padTo(x, itemClass(len(x)+1)), nil
}

// Unpad reverses Pad. It requires a size class and exactly one 0x80 before the trailing zeros; anything else is
// ErrIntegrity (IT-2).
func Unpad(p []byte) ([]byte, error) {
	if !isItemClass(len(p)) {
		return nil, ErrIntegrity
	}
	return unpad(p)
}
