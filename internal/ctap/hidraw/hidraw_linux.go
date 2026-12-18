//go:build linux

package hidraw

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// Locations of hidraw devices (SK-2, SK-10).
const (
	sysHidraw = "/sys/class/hidraw"
	devDir    = "/dev"
)

// System opens every FIDO security key under /dev/hidraw* (SK-2) that passes the descriptor checks of 27 HB-3 after
// the open (a USB hidraw node with the FIDO usage, not a uhid device). Devices the user may not open or that fail
// the checks are skipped; if FIDO devices exist but none is usable, the last error is returned so that the user can
// fix the udev rule (SK-10) or sees why the key was refused. No device is an empty list.
func System() ([]ctap.Conn, error) {
	return openFIDO(sysHidraw, devDir, system.checkFile)
}

func openFIDO(sys, dev string, check func(*os.File) error) ([]ctap.Conn, error) {
	names, err := fidoDevices(sys)
	if err != nil {
		return nil, err
	}
	var out []ctap.Conn
	var last error
	for _, n := range names {
		f, err := os.OpenFile(filepath.Join(dev, n), os.O_RDWR, 0) //nolint:gosec // G304: a hidrawN name from sysfs
		if err != nil {
			last = err
			continue
		}
		if err := check(f); err != nil {
			_ = f.Close()
			last = err
			continue
		}
		out = append(out, &hidraw{r: f, w: f})
	}
	if len(out) == 0 {
		return nil, last
	}
	return out, nil
}

// fidoDevices returns the names (hidrawN) whose report descriptor declares the FIDO usage. A missing class directory
// (no HID devices, no sysfs) is an empty list.
func fidoDevices(sys string) ([]string, error) {
	entries, err := os.ReadDir(sys)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		desc, err := os.ReadFile(filepath.Join(sys, e.Name(), "device", "report_descriptor")) //nolint:gosec // G304: sysfs
		if err != nil {
			continue
		}
		if ctap.IsFIDO(desc) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// hidraw is a /dev/hidraw* device (r and w are the same file; tests use a pipe pair). FIDO devices use no report
// ids, so a write is prefixed with report id 0 and a read returns the report as is.
type hidraw struct {
	r, w *os.File
}

func (h *hidraw) WriteReport(p []byte) error {
	_, err := h.w.Write(append([]byte{0}, p...))
	return err
}

// ReadReport reads one report. The kernel's hidraw node is pollable, so ctx ends a waiting read through the
// deadline.
func (h *hidraw) ReadReport(ctx context.Context) ([]byte, error) {
	_ = h.r.SetReadDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = h.r.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	buf := make([]byte, ctap.ReportSize)
	n, err := h.r.Read(buf)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (h *hidraw) Close() error {
	if h.r == h.w {
		return h.r.Close()
	}
	return errors.Join(h.r.Close(), h.w.Close())
}
