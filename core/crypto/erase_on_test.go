//go:build goexperiment.runtimesecret

package crypto

import (
	"runtime"
	"runtime/secret"
	"testing"
)

// TestEraseSecretMode: with the experiment, Erase runs f in secret mode (on the platforms runtime/secret supports)
// and only then (MH-1).
func TestEraseSecretMode(t *testing.T) {
	if !EraseBuilt {
		t.Fatal("EraseBuilt is false in a build with the experiment")
	}
	supported := runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	var inside bool
	Erase(func() { inside = secret.Enabled() })
	if inside != supported {
		t.Fatalf("secret mode inside Erase: %v on %s/%s", inside, runtime.GOOS, runtime.GOARCH)
	}
	if secret.Enabled() {
		t.Fatal("secret mode after Erase")
	}
}
