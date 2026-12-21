//go:build goexperiment.runtimesecret

package crypto

import "runtime/secret"

// EraseBuilt reports whether this binary was built with GOEXPERIMENT=runtimesecret, so that Erase uses
// runtime/secret (spec 01 §14, MH-1). On platforms other than linux/amd64 and linux/arm64 runtime/secret runs f
// unchanged even then.
const EraseBuilt = true

// Erase runs f so that the registers and the stack f used are erased before Erase returns and the heap memory f
// allocated is erased when the garbage collector frees it (runtime/secret.Do, spec 01 MH-1). Results that are not
// secret and outlive f go into memory the caller allocated before (MH-2); f does not grow slices or maps (MH-3).
func Erase(f func()) { secret.Do(f) }
