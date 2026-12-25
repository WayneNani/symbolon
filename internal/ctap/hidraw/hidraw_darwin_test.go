//go:build cgo

package hidraw

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// TestSystem lists the HID devices of the machine and opens and closes every security key: no PIN, no touch. Without
// a key it covers the filter alone.
func TestSystem(t *testing.T) {
	conns, err := System()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range conns {
		if err := c.WriteReport(make([]byte, ctap.ReportSize-1)); !errors.Is(err, ctap.ErrDevice) {
			t.Errorf("short report: %v", err)
		}
		a, err := ctap.Open(context.Background(), c)
		if err != nil {
			t.Errorf("getInfo: %v", err)
		} else {
			t.Logf("%v", a.Info().Versions)
		}
		if err := c.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
		if err := c.WriteReport(make([]byte, ctap.ReportSize)); !errors.Is(err, os.ErrClosed) {
			t.Errorf("write after close: %v", err)
		}
		if err := c.Close(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("second close: %v", err)
		}
	}
	if len(conns) == 0 {
		t.Skip("no security key is connected")
	}
}

// TestFromFD: the broker of 27 exists on Linux only.
func TestFromFD(t *testing.T) {
	if _, err := FromFD(0); !errors.Is(err, ctap.ErrUnsupported) {
		t.Fatal(err)
	}
}
