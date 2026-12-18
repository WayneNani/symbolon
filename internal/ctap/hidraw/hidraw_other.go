//go:build !linux

package hidraw

import "github.com/WayneNani/symbolon/internal/ctap"

// System reports ErrUnsupported: macOS and Windows use their platform APIs (OI-230).
func System() ([]ctap.Conn, error) { return nil, ctap.ErrUnsupported }

// FromFD reports ErrUnsupported (27 is Linux only).
func FromFD(int) (ctap.Conn, error) { return nil, ctap.ErrUnsupported }
