//go:build !goexperiment.runtimesecret

package crypto

// EraseBuilt reports whether this binary was built with GOEXPERIMENT=runtimesecret, so that Erase uses
// runtime/secret (spec 01 §14, MH-1).
const EraseBuilt = false

// Erase runs f. A build with GOEXPERIMENT=runtimesecret erases the registers, stack and heap memory f used
// (runtime/secret.Do, spec 01 MH-1); this build cannot.
func Erase(f func()) { f() }
