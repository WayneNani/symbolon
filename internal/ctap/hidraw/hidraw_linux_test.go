//go:build linux

package hidraw

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// fakeSys builds a /sys/class/hidraw tree and a /dev directory: hidraw0 is a FIDO key, hidraw1 a keyboard, hidraw2
// has no readable descriptor, hidraw3 is a FIDO key without a device node.
func fakeSys(t *testing.T) (sys, dev string) {
	t.Helper()
	sys, dev = t.TempDir(), t.TempDir()
	descs := map[string][]byte{
		"hidraw0": {0x06, 0xd0, 0xf1, 0x09, 0x01},
		"hidraw1": {0x05, 0x01, 0x09, 0x06},
		"hidraw3": {0x06, 0xd0, 0xf1, 0x09, 0x01},
	}
	for _, n := range []string{"hidraw0", "hidraw1", "hidraw2", "hidraw3"} {
		d := filepath.Join(sys, n, "device")
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if desc, ok := descs[n]; ok {
			if err := os.WriteFile(filepath.Join(d, "report_descriptor"), desc, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(dev, "hidraw0"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return sys, dev
}

func accept(*os.File) error { return nil }

func TestFIDODevices(t *testing.T) {
	sys, dev := fakeSys(t)
	names, err := fidoDevices(sys)
	if err != nil || len(names) != 2 || names[0] != "hidraw0" || names[1] != "hidraw3" {
		t.Fatalf("%v %v", names, err)
	}
	if names, err := fidoDevices(filepath.Join(sys, "missing")); err != nil || names != nil {
		t.Fatalf("missing class: %v %v", names, err)
	}
	if _, err := fidoDevices(filepath.Join(sys, "hidraw0", "device", "report_descriptor")); err == nil {
		t.Fatal("a file as class directory")
	}
	conns, err := openFIDO(sys, dev, accept)
	if err != nil || len(conns) != 1 {
		t.Fatalf("open: %d %v", len(conns), err)
	}
	if err := conns[0].Close(); err != nil {
		t.Fatal(err)
	}
	checked := 0
	refuse := func(*os.File) error { checked++; return ctap.ErrDevice }
	if conns, err := openFIDO(sys, dev, refuse); conns != nil || err == nil || checked != 1 {
		t.Fatalf("refused device: %v %v %d", conns, err, checked)
	}
	if err := os.Remove(filepath.Join(sys, "hidraw3", "device", "report_descriptor")); err != nil {
		t.Fatal(err)
	}
	if _, err := openFIDO(sys, dev, refuse); !errors.Is(err, ctap.ErrDevice) {
		t.Fatalf("refused device: %v", err)
	}
	if _, err := openFIDO(sys, filepath.Join(dev, "missing"), accept); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no device node: %v", err)
	}
	if conns, err := openFIDO(filepath.Join(sys, "missing"), dev, accept); err != nil || conns != nil {
		t.Fatalf("no devices: %v %v", conns, err)
	}
	if _, err := openFIDO(filepath.Join(sys, "hidraw0", "device", "report_descriptor"), dev, accept); err == nil {
		t.Fatal("a file as class directory")
	}
}

// TestHidraw drives the report I/O over two pipes: writes carry report id 0, reads return the report, a cancelled
// context ends a waiting read.
func TestHidraw(t *testing.T) {
	devR, hostW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	hostR, devW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	h := &hidraw{r: devR, w: devW}
	report := bytes.Repeat([]byte{7}, ctap.ReportSize)
	if err := h.WriteReport(report); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, ctap.ReportSize+1)
	if _, err := hostR.Read(got); err != nil || got[0] != 0 || !bytes.Equal(got[1:], report) {
		t.Fatalf("written %x %v", got, err)
	}
	if _, err := hostW.Write(report); err != nil {
		t.Fatal(err)
	}
	if p, err := h.ReadReport(context.Background()); err != nil || !bytes.Equal(p, report) {
		t.Fatalf("read %x %v", p, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.ReadReport(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled read: %v", err)
	}
	_ = hostW.Close()
	if _, err := h.ReadReport(context.Background()); err == nil {
		t.Fatal("read after the other end closed")
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteReport(report); err == nil {
		t.Fatal("write after close")
	}
	_ = hostR.Close()
}
