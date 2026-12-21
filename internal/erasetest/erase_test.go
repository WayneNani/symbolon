//go:build goexperiment.runtimesecret && linux && (amd64 || arm64) && !race && !asan && !msan

package erasetest

import (
	"runtime/debug"
	"testing"
	"unsafe"

	"github.com/WayneNani/symbolon/core/crypto"
)

// pattern is the "secret" the test writes onto the stack; salt keeps the value out of the code as a constant.
const pattern = 0x53796d626f6c6f6e

var salt uint64 // zero; a variable, so that pattern ^ salt is computed at run time

// scanSize is how far below the caller's frame the test looks for the pattern. grow makes the goroutine's stack far
// larger first, so that the whole range is stack memory of this goroutine.
const scanSize = 32 << 10

// fill puts 2 KiB of the pattern into its own stack frame.
//
//go:noinline
func fill() {
	var a [256]uint64
	for i := range a {
		a[i] = pattern ^ salt
	}
	keep(&a)
}

// keep stops the compiler from dropping a.
//
//go:noinline
func keep(*[256]uint64) {}

// grow uses about 128 KiB of stack, so that the stack is copied to a larger one before the test measures.
//
//go:noinline
func grow(n int) byte {
	var pad [128]byte
	pad[n%len(pad)] = byte(n)
	if n == 0 {
		return pad[0]
	}
	return grow(n-1) ^ pad[n%len(pad)]
}

// found reports whether the n bytes below p hold an 8-byte-aligned copy of the pattern.
//
//go:noinline
func found(p unsafe.Pointer, n int) bool {
	words := unsafe.Slice((*uint64)(unsafe.Add(p, -n)), n/8)
	for _, w := range words {
		if w == pattern^salt {
			return true
		}
	}
	return false
}

// leftOnStack runs fill, through crypto.Erase or directly, on a fresh goroutine with a grown stack and reports
// whether the pattern is still below the caller's frame afterwards.
func leftOnStack(erase bool) bool {
	out := make(chan bool)
	go func() {
		grow(1024)
		var marker uint64
		if erase {
			crypto.Erase(fill)
		} else {
			fill()
		}
		out <- found(unsafe.Pointer(&marker), scanSize)
	}()
	return <-out
}

// TestEraseClearsStack: without Erase the pattern stays on the stack (the check can see it); with Erase it is gone
// once Erase returns (MH-1).
func TestEraseClearsStack(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1)) // no stack shrinking while the test measures
	if !crypto.EraseBuilt {
		t.Fatal("built with the experiment, but crypto.EraseBuilt is false")
	}
	if !leftOnStack(false) {
		t.Fatal("the pattern is not found on the stack without Erase: the check cannot see it")
	}
	if leftOnStack(true) {
		t.Fatal("the pattern is still on the stack after crypto.Erase")
	}
}
