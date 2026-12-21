package sysdep

import "errors"

// ErrUnsupported is returned by the calls a platform does not offer (PeerCred, Harden and Hardened outside Linux and
// macOS).
var ErrUnsupported = errors.New("sysdep: not supported on this platform")
