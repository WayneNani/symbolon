//go:build !linux

package hidraw

import "github.com/WayneNani/symbolon/internal/ctap"

// System reports ErrUnsupported: macOS and Windows use their platform APIs (OI-230).
func System() ([]ctap.Conn, error) { return nil, ctap.ErrUnsupported }
