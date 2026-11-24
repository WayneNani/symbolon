package sandbox

import "golang.org/x/sys/unix"

// auditArch is the architecture the seccomp filter accepts; foreignCalls the first number of the x32 ABI
// (__X32_SYSCALL_BIT), whose calls share the architecture value of x86-64 and are denied as a whole.
const (
	auditArch    = unix.AUDIT_ARCH_X86_64
	foreignCalls = 0x40000000
)
