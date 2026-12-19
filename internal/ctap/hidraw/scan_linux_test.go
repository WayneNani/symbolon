//go:build linux

package hidraw

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// scanTree adds /sys/class/hidraw to fakeTree: hidraw3 is the USB key 241:3, hidraw4 a uhid key, hidraw5 a FIDO
// node outside /sys/devices, hidraw7 a keyboard.
func scanTree(t *testing.T) *Scanner {
	t.Helper()
	c := fakeTree(t)
	root := filepath.Dir(c.sysDevices)
	class := filepath.Join(root, "class", "hidraw")
	kbd := []byte{0x05, 0x01, 0x09, 0x06}
	for name, n := range map[string]struct {
		target string
		desc   []byte
	}{
		"hidraw3": {"devices/pci0000:00/usb1/1-1/1-1:1.1/0003:1050:0407.0001/hidraw/hidraw3", fidoDesc},
		"hidraw4": {"devices/virtual/misc/uhid/0003:1050:0407.0002/hidraw/hidraw4", fidoDesc},
		"hidraw5": {"elsewhere/hidraw5", fidoDesc},
		"hidraw7": {"devices/pci0000:00/usb1/1-4/1-4:1.0/0003:046d:c08b.0003/hidraw/hidraw7", kbd},
	} {
		dir := filepath.Join(root, n.target)
		if err := os.MkdirAll(filepath.Join(dir, "device"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "device", "report_descriptor"), n.desc, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(class, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dir, filepath.Join(class, name)); err != nil {
			t.Fatal(err)
		}
	}
	c.dev = good()
	return &Scanner{c: c, sys: class, dev: t.TempDir(), open: openPipe(t), name: func(*os.File) (string, error) {
		return "YubiKey", nil
	}}
}

// openPipe opens the read end of a fresh pipe for any path (the checks run on the fake device).
func openPipe(t *testing.T) func(string) (*os.File, error) {
	return func(string) (*os.File, error) {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		return r, nil
	}
}

func closed(f *os.File) bool {
	_, err := f.Stat()
	return errors.Is(err, os.ErrClosed)
}

// TestScannerNodes: only FIDO nodes below /sys/devices and outside /sys/devices/virtual qualify (27 HB-2 1, 2); the
// refused FIDO nodes come back with their reasons, other HID devices are skipped silently.
func TestScannerNodes(t *testing.T) {
	s := scanTree(t)
	nodes, refusals := s.Nodes()
	want := filepath.Join(s.c.sysDevices, "pci0000:00/usb1/1-1/1-1:1.1/0003:1050:0407.0001/hidraw/hidraw3")
	if !reflect.DeepEqual(nodes, []Node{{Name: "hidraw3", Path: want}}) {
		t.Fatalf("nodes: %+v", nodes)
	}
	if len(refusals) != 2 || !strings.HasPrefix(refusals[0].Error(), "hidraw4: ") ||
		!strings.HasSuffix(refusals[0].Error(), "virtual device (uhid)") ||
		!strings.HasSuffix(refusals[1].Error(), "sysfs node outside /sys/devices") ||
		!errors.Is(refusals[1], ctap.ErrDevice) {
		t.Fatalf("refusals: %v", refusals)
	}

	s.sys = filepath.Join(t.TempDir(), "none")
	if nodes, refusals := s.Nodes(); nodes != nil || refusals != nil {
		t.Fatalf("no class directory: %v %v", nodes, refusals)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.sys = file
	if nodes, refusals := s.Nodes(); nodes != nil || len(refusals) != 1 {
		t.Fatalf("unreadable class directory: %v %v", nodes, refusals)
	}
}

// TestScannerOpen: the open descriptor must still be the device that Nodes found (27 HB-2 3).
func TestScannerOpen(t *testing.T) {
	s := scanTree(t)
	nodes, _ := s.Nodes()
	n := nodes[0]

	var opened *os.File
	open := s.open
	s.open = func(p string) (*os.File, error) {
		if p != filepath.Join(s.dev, "hidraw3") {
			t.Errorf("path %s", p)
		}
		f, err := open(p)
		opened = f
		return f, err
	}
	f, err := s.Open(n)
	if err != nil || f != opened || closed(f) {
		t.Fatalf("accepted: %v", err)
	}
	if name, err := s.Product(f); name != "YubiKey" || err != nil {
		t.Fatalf("product: %q %v", name, err)
	}

	for name, tc := range map[string]struct {
		node   Node
		mod    func(*fake)
		reason string
	}{
		"renumbered":      {Node{Name: "hidraw3", Path: n.Path + "x"}, func(*fake) {}, "device changed"},
		"renumbered down": {Node{Name: "hidraw3", Path: n.Path[:len(n.Path)-1]}, func(*fake) {}, "device changed"},
		"replaced":        {n, func(f *fake) { f.busType = 5 }, "not on the USB bus"},
	} {
		dev := good()
		tc.mod(&dev)
		s.c.dev = dev
		f, err := s.Open(tc.node)
		if f != nil || !errors.Is(err, ctap.ErrDevice) || !strings.HasSuffix(err.Error(), tc.reason) ||
			!closed(opened) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for _, bad := range []string{"../hidraw3", "z/hidraw3"} {
		opened = nil
		if f, err := s.Open(Node{Name: bad, Path: n.Path}); f != nil || opened != nil ||
			!strings.HasSuffix(err.Error(), "bad node name") {
			t.Fatalf("bad name %s: %v", bad, err)
		}
	}
	io := errors.New("io")
	s.open = func(string) (*os.File, error) { return nil, io }
	if f, err := s.Open(n); f != nil || !errors.Is(err, io) {
		t.Fatalf("open: %v", err)
	}
}

func TestNewScanner(t *testing.T) {
	s := NewScanner()
	if s.sys != sysHidraw || s.dev != devDir || s.c != system || s.open == nil || s.name == nil {
		t.Fatalf("%+v", s)
	}
	if _, err := openNode(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("openNode: %v", err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawName(null); err == nil {
		t.Fatal("HIDIOCGRAWNAME on /dev/null")
	}
	_ = null.Close()
	if _, err := rawName(nil); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("nil file: %v", err)
	}
	if _, err := rawName(null); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed: %v", err)
	}
}
