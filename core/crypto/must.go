package crypto

// invariantPanic is the panic value of must. A panic means a bug in this package, never bad input.
const invariantPanic = "crypto: internal invariant violated"

// must unwraps results of standard-library calls that can only fail on programming errors (for example a key
// of a fixed size that the caller already checked). It panics if err is non-nil.
func must[T any](v T, err error) T {
	if err != nil {
		panic(invariantPanic)
	}
	return v
}
