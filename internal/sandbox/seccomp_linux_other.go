//go:build linux && !amd64 && !arm64

package sandbox

import "errors"

// useSeccomp is true, but there is no filter for this architecture: the level reports no seccomp.
var useSeccomp = true

// installSeccomp has no filter for this architecture (the release builds are amd64 and arm64).
func installSeccomp(uint32) (bool, error) { return false, errors.ErrUnsupported }
