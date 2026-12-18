//go:build linux

package hidraw

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/WayneNani/symbolon/internal/ctap"
)

const procDevices = `Character devices:
  1 mem
  4 tty
 29 fb
241 hidraw x
241 hidraw
242 bsg

Block devices:
  8 sd
250 hidraw
`

// fake answers the device queries of one descriptor.
type fake struct {
	mode    uint32
	rdev    uint64
	statErr error
	busType uint32
	busErr  error
	desc    []byte
	descErr error
}

func (f fake) stat(int) (uint32, uint64, error) { return f.mode, f.rdev, f.statErr }
func (f fake) bus(int) (uint32, error)          { return f.busType, f.busErr }
func (f fake) descriptor(int) ([]byte, error)   { return f.desc, f.descErr }

var fidoDesc = []byte{0x06, 0xd0, 0xf1, 0x09, 0x01}

// fakeTree builds /proc/devices and /sys with a USB hidraw node 241:3, a uhid node 241:4, a node 241:5 outside
// /sys/devices, no node for 241:6, and USB nodes 240:3 and 242:3 of other drivers.
func fakeTree(t *testing.T) checker {
	t.Helper()
	root := t.TempDir()
	proc := filepath.Join(root, "devices")
	if err := os.WriteFile(proc, []byte(procDevices), 0o600); err != nil {
		t.Fatal(err)
	}
	sys := filepath.Join(root, "sys")
	targets := map[string]string{
		"241:3": "devices/pci0000:00/usb1/1-1/1-1:1.1/0003:1050:0407.0001/hidraw/hidraw3",
		"241:4": "devices/virtual/misc/uhid/0003:1050:0407.0002/hidraw/hidraw4",
		"241:5": "elsewhere/hidraw5",
		"240:3": "devices/pci0000:00/usb1/1-2/1-2:1.0/tty/ttyX",
		"242:3": "devices/pci0000:00/usb1/1-3/1-3:1.0/bsg/x",
	}
	if err := os.MkdirAll(filepath.Join(sys, "dev", "char"), 0o700); err != nil {
		t.Fatal(err)
	}
	for node, target := range targets {
		dir := filepath.Join(sys, target)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dir, filepath.Join(sys, "dev", "char", node)); err != nil {
			t.Fatal(err)
		}
	}
	real, err := filepath.EvalSymlinks(sys)
	if err != nil {
		t.Fatal(err)
	}
	return checker{procDevices: proc, sysDevChar: filepath.Join(sys, "dev", "char"),
		sysDevices: filepath.Join(real, "devices")}
}

func good() fake {
	return fake{mode: unix.S_IFCHR | 0o600, rdev: unix.Mkdev(241, 3), busType: busUSB, desc: fidoDesc}
}

// TestCheck covers every check of 27 HB-3 in its order: each fault alone refuses the descriptor with its reason.
func TestCheck(t *testing.T) {
	c := fakeTree(t)
	io := errors.New("io")
	for name, tc := range map[string]struct {
		mod    func(*fake)
		reason string
	}{
		"accepted":      {func(*fake) {}, ""},
		"fstat":         {func(f *fake) { f.statErr = io }, "fstat failed"},
		"regular file":  {func(f *fake) { f.mode = unix.S_IFREG | 0o600 }, "not a character device"},
		"lower major":   {func(f *fake) { f.rdev = unix.Mkdev(240, 3) }, "not a hidraw device"},
		"higher major":  {func(f *fake) { f.rdev = unix.Mkdev(242, 3) }, "not a hidraw device"},
		"uhid":          {func(f *fake) { f.rdev = unix.Mkdev(241, 4) }, "virtual device (uhid)"},
		"outside sysfs": {func(f *fake) { f.rdev = unix.Mkdev(241, 5) }, "sysfs node outside /sys/devices"},
		"no sysfs node": {func(f *fake) { f.rdev = unix.Mkdev(241, 6) }, "no sysfs node"},
		"rawinfo":       {func(f *fake) { f.busErr = io }, "HIDIOCGRAWINFO failed"},
		"bluetooth":     {func(f *fake) { f.busType = 5 }, "not on the USB bus"},
		"rdesc":         {func(f *fake) { f.descErr = io }, "HIDIOCGRDESC failed"},
		"keyboard":      {func(f *fake) { f.desc = []byte{0x05, 0x01, 0x09, 0x06} }, "no FIDO usage"},
	} {
		f := good()
		tc.mod(&f)
		c.dev = f
		err := c.check(3)
		if tc.reason == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.Is(err, ctap.ErrDevice) || !strings.HasSuffix(err.Error(), ": "+tc.reason) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c.dev = good()
	c.procDevices = filepath.Join(t.TempDir(), "missing")
	if err := c.check(3); !errors.Is(err, ctap.ErrDevice) || !strings.Contains(err.Error(), "/proc/devices") {
		t.Fatalf("no /proc/devices: %v", err)
	}
}

func TestHidrawMajor(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		text string
		want uint32
		err  error
	}{
		"listed":       {procDevices, 241, nil},
		"block only":   {"Character devices:\n  1 mem\n\nBlock devices:\n250 hidraw\n", 0, errNoHidraw},
		"no section":   {"241 hidraw\n", 0, errNoHidraw},
		"three fields": {"Character devices:\n241 hidraw x\n", 0, errNoHidraw},
		"other driver": {"Character devices:\n  1 mem\n", 0, errNoHidraw},
		"malformed":    {"Character devices:\nx hidraw\n", 0, strconv.ErrSyntax},
		"too large":    {"Character devices:\n4294967296 hidraw\n", 0, strconv.ErrRange},
		"first of two": {"Character devices:\n241 hidraw\n242 hidraw\n", 241, nil},
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_"))
		if err := os.WriteFile(p, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := hidrawMajor(p)
		if !errors.Is(err, c.err) || (c.err == nil) != (err == nil) || (err == nil && got != c.want) {
			t.Errorf("%s: %d %v", name, got, err)
		}
	}
	if _, err := hidrawMajor(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, errNoHidraw) {
		t.Fatalf("missing file: %v", err)
	}
}

// TestFromFD: an accepted descriptor that arrives blocking becomes non-blocking (a cancelled read returns at once);
// a refused one is closed.
func TestFromFD(t *testing.T) {
	c := fakeTree(t)
	c.dev = good()
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(p[1]) }()
	conn, err := c.fromFD(p[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	flags, err := unix.FcntlInt(uintptr(p[0]), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_NONBLOCK == 0 {
		t.Fatalf("flags %x %v", flags, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := conn.ReadReport(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}

	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(p[1]) }()
	bad := good()
	bad.busType = 5
	c.dev = bad
	if _, err := c.fromFD(p[0]); !errors.Is(err, ctap.ErrDevice) || !strings.HasSuffix(err.Error(), "USB bus") {
		t.Fatalf("refused: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(p[0]), unix.F_GETFL, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("refused descriptor still open: %v", err)
	}
	if _, err := FromFD(-1); !errors.Is(err, ctap.ErrDevice) {
		t.Fatalf("invalid descriptor: %v", err)
	}
	c.dev = good()
	if conn, err := c.fromFD(-1); conn != nil || !errors.Is(err, ctap.ErrDevice) ||
		!strings.HasSuffix(err.Error(), "O_NONBLOCK failed") {
		t.Fatalf("no descriptor to make non-blocking: %v", err)
	}
}

// TestCheckFile: the checks run on the descriptor of an open file without making it blocking.
func TestCheckFile(t *testing.T) {
	c := fakeTree(t)
	c.dev = good()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := c.checkFile(f); err != nil {
		t.Fatalf("accepted: %v", err)
	}
	if err := c.checkFile(nil); !errors.Is(err, ctap.ErrDevice) {
		t.Fatalf("no file: %v", err)
	}
}

// TestKernelQueries runs the real queries on /dev/null: a character device that is no hidraw node.
func TestKernelQueries(t *testing.T) {
	f, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = f.Close() }()
	fd := int(f.Fd())
	mode, _, err := kernel{}.stat(fd)
	if err != nil || mode&unix.S_IFMT != unix.S_IFCHR {
		t.Fatalf("stat %o %v", mode, err)
	}
	if _, err := (kernel{}).bus(fd); err == nil {
		t.Fatal("HIDIOCGRAWINFO on /dev/null")
	}
	if _, err := (kernel{}).descriptor(fd); err == nil {
		t.Fatal("HIDIOCGRDESC on /dev/null")
	}
	if _, _, err := (kernel{}).stat(-1); err == nil {
		t.Fatal("stat of -1")
	}
	if err := system.checkFile(f); !errors.Is(err, ctap.ErrDevice) {
		t.Fatalf("/dev/null accepted: %v", err)
	}
	closed, _ := os.Open(os.DevNull)
	_ = closed.Close()
	if err := system.checkFile(closed); !errors.Is(err, ctap.ErrDevice) {
		t.Fatalf("closed file: %v", err)
	}
}

// TestRealKey runs the descriptor checks and the real ioctls on every FIDO key the user may open; it skips without
// one (CI). Run it on a machine with a key: go test -run TestRealKey ./internal/ctap/hidraw.
func TestRealKey(t *testing.T) {
	names, err := fidoDevices(sysHidraw)
	if err != nil {
		t.Fatal(err)
	}
	opened := 0
	for _, n := range names {
		f, err := os.OpenFile(filepath.Join(devDir, n), os.O_RDWR, 0)
		if err != nil {
			continue
		}
		opened++
		if err := system.checkFile(f); err != nil {
			t.Errorf("%s: %v", n, err)
		}
		raw, _ := f.SyscallConn()
		_ = raw.Control(func(fd uintptr) {
			desc, err := (kernel{}).descriptor(int(fd))
			if err != nil || !ctap.IsFIDO(desc) {
				t.Errorf("%s: descriptor %x %v", n, desc, err)
			}
			if bus, err := (kernel{}).bus(int(fd)); err != nil || bus != busUSB {
				t.Errorf("%s: bus %d %v", n, bus, err)
			}
		})
		_ = f.Close()
	}
	if opened == 0 {
		t.Skip("no FIDO security key that this user may open")
	}
	conns, err := System()
	if err != nil || len(conns) != opened {
		t.Fatalf("System: %d %v", len(conns), err)
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestDescSize(t *testing.T) {
	for in, want := range map[int]int{-1: 0, 0: 0, 34: 34, 4095: 4095, 4096: 4095, 1 << 20: 4095} {
		if got := descSize(in); got != want {
			t.Errorf("%d: %d", in, got)
		}
	}
}
