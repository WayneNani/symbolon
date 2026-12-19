//go:build linux

package hidraw

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// HID constants of the descriptor checks (linux/input.h, linux/hidraw.h).
const (
	busUSB = 3
	// ioctlRDescSize is HIDIOCGRDESCSIZE, _IOR('H', 0x01, int).
	ioctlRDescSize = 0x80044801
	// maxRDesc is HID_MAX_DESCRIPTOR_SIZE - 1, the longest descriptor HIDIOCGRDESC returns.
	maxRDesc = 4095
)

// device answers the queries of the checks on an open descriptor; tests replace it.
type device interface {
	// stat returns the file type bits and the device number (fstat).
	stat(fd int) (mode uint32, rdev uint64, err error)
	// bus returns the bus type of HIDIOCGRAWINFO.
	bus(fd int) (uint32, error)
	// descriptor returns the report descriptor of HIDIOCGRDESC.
	descriptor(fd int) ([]byte, error)
}

// checker runs the checks of 27 HB-3 (and HB-2 3 on a node the app opened itself) on a descriptor.
type checker struct {
	dev         device
	procDevices string // /proc/devices
	sysDevChar  string // /sys/dev/char
	sysDevices  string // /sys/devices: every accepted node resolves below it
}

var system = checker{dev: kernel{}, procDevices: "/proc/devices", sysDevChar: "/sys/dev/char",
	sysDevices: "/sys/devices"}

// refused is ErrDevice with the reason (shown to the user as "security key refused").
func refused(reason string) error { return fmt.Errorf("%w: %s", ctap.ErrDevice, reason) }

// check accepts only a character device with the hidraw major number whose sysfs node lies below /sys/devices but
// not below /sys/devices/virtual (uhid), on the USB bus, with the FIDO usage in its report descriptor.
func (c checker) check(fd int) error {
	_, err := c.inspect(fd)
	return err
}

// inspect runs the checks of check and returns the resolved sysfs node of the device (/sys/devices/…/hidrawN), which
// names the physical device across renumbering (27 HB-2 3).
func (c checker) inspect(fd int) (string, error) {
	mode, rdev, err := c.dev.stat(fd)
	if err != nil {
		return "", refused("fstat failed")
	}
	if mode&unix.S_IFMT != unix.S_IFCHR {
		return "", refused("not a character device")
	}
	major, err := hidrawMajor(c.procDevices)
	if err != nil {
		return "", refused("no hidraw driver in /proc/devices")
	}
	if unix.Major(rdev) != major {
		return "", refused("not a hidraw device")
	}
	node := filepath.Join(c.sysDevChar, fmt.Sprintf("%d:%d", unix.Major(rdev), unix.Minor(rdev)))
	path, err := filepath.EvalSymlinks(node)
	if err != nil {
		return "", refused("no sysfs node")
	}
	if err := c.physical(path); err != nil {
		return "", err
	}
	bus, err := c.dev.bus(fd)
	if err != nil {
		return "", refused("HIDIOCGRAWINFO failed")
	}
	if bus != busUSB {
		return "", refused("not on the USB bus")
	}
	desc, err := c.dev.descriptor(fd)
	if err != nil {
		return "", refused("HIDIOCGRDESC failed")
	}
	if !ctap.IsFIDO(desc) {
		return "", refused("no FIDO usage")
	}
	return path, nil
}

// physical accepts a resolved sysfs node below /sys/devices but not below /sys/devices/virtual (uhid, 27 HB-2 2).
func (c checker) physical(path string) error {
	if !strings.HasPrefix(path, c.sysDevices+"/") {
		return refused("sysfs node outside /sys/devices")
	}
	if strings.HasPrefix(path, filepath.Join(c.sysDevices, "virtual")+"/") {
		return refused("virtual device (uhid)")
	}
	return nil
}

// errNoHidraw: /proc/devices lists no character device driver "hidraw".
var errNoHidraw = errors.New("hidraw: no hidraw driver")

// hidrawMajor returns the major number of the character device driver "hidraw" in /proc/devices (the section
// "Character devices:" up to the first empty line).
func hidrawMajor(path string) (uint32, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: /proc/devices or a test file
	if err != nil {
		return 0, err
	}
	_, chars, _ := strings.Cut(string(b), "Character devices:\n") // none: empty, no driver found
	chars, _, _ = strings.Cut(chars, "\n\n")
	for line := range strings.SplitSeq(chars, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[1] == "hidraw" {
			n, err := strconv.ParseUint(f[0], 10, 32)
			return uint32(n), err
		}
	}
	return 0, errNoHidraw
}

// kernel queries the real device.
type kernel struct{}

func (kernel) stat(fd int) (uint32, uint64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, 0, err
	}
	return st.Mode, st.Rdev, nil
}

func (kernel) bus(fd int) (uint32, error) {
	info, err := unix.IoctlHIDGetRawInfo(fd)
	if err != nil {
		return 0, err
	}
	return info.Bustype, nil
}

func (kernel) descriptor(fd int) ([]byte, error) {
	size, err := unix.IoctlGetInt(fd, ioctlRDescSize)
	if err != nil {
		return nil, err
	}
	n := descSize(size)
	var d unix.HIDRawReportDescriptor
	d.Size = uint32(n) //nolint:gosec // G115: 0…4095
	if err := unix.IoctlHIDGetDesc(fd, &d); err != nil {
		return nil, err
	}
	return bytes.Clone(d.Value[:n]), nil
}

// descSize bounds the size HIDIOCGRDESCSIZE reported to 0…4095: the kernel never reports more, and a lying driver
// gets a truncated descriptor instead of a panic.
func descSize(n int) int { return min(max(n, 0), maxRDesc) }

// FromFD takes a descriptor of a FIDO device that the broker handed over (27 HB-3): it checks it, sets O_NONBLOCK
// (a descriptor passed over D-Bus arrives blocking, and the 60-second limit and CTAPHID_CANCEL of SK-2 need a
// pollable file) and returns the connection. A descriptor that fails is closed; the error wraps ctap.ErrDevice.
func FromFD(fd int) (ctap.Conn, error) { return system.fromFD(fd) }

func (c checker) fromFD(fd int) (ctap.Conn, error) {
	if err := c.check(fd); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, refused("O_NONBLOCK failed")
	}
	f := os.NewFile(uintptr(fd), "hidraw")
	return &hidraw{r: f, w: f}, nil
}

// checkFile runs the checks on a node the app opened itself (27 HB-2 3: the node may have been renumbered or
// replaced by a uhid device since the sysfs check), without putting the file into blocking mode.
func (c checker) checkFile(f *os.File) error {
	_, err := c.inspectFile(f)
	return err
}

// inspectFile is inspect on an open file.
func (c checker) inspectFile(f *os.File) (string, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return "", refused("no descriptor")
	}
	var path string
	var cerr error
	if err := raw.Control(func(fd uintptr) { path, cerr = c.inspect(int(fd)) }); err != nil {
		return "", refused("no descriptor")
	}
	return path, cerr
}
