//go:build !linux && !(darwin && cgo)

package hidraw

import "github.com/WayneNani/symbolon/internal/ctap"

// System reports ErrUnsupported: Windows uses its platform API (OI-230), and on macOS IOKit needs cgo.
func System() ([]ctap.Conn, error) { return nil, ctap.ErrUnsupported }

// FromFD reports ErrUnsupported (27 is Linux only).
func FromFD(int) (ctap.Conn, error) { return nil, ctap.ErrUnsupported }
