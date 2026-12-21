//go:build !goexperiment.runtimesecret

package crypto

import "testing"

// TestEraseNotBuilt: without the experiment EraseBuilt is false (MH-4: the binary says what it is).
func TestEraseNotBuilt(t *testing.T) {
	if EraseBuilt {
		t.Fatal("EraseBuilt is true in a build without the experiment")
	}
}
