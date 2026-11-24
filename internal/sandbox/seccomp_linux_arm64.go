package sandbox

import "golang.org/x/sys/unix"

// auditArch is the architecture the seccomp filter accepts; arm64 has no second ABI under the same value.
const (
	auditArch    = unix.AUDIT_ARCH_AARCH64
	foreignCalls = 0
)
