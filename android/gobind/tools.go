//go:build tools

// Package gobind pins the gomobile version that binds the core into the Android library (AP 3.1,
// docs/android.md). gomobile bind runs in this module so that golang.org/x/mobile stays out of the main module's
// go.mod: `make android-aar` (tools/android/build.sh) binds github.com/WayneNani/symbolon/mobile from here.
package gobind

import (
	_ "github.com/WayneNani/symbolon/mobile"
	_ "golang.org/x/mobile/bind"
)
