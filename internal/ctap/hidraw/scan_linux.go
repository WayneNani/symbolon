//go:build linux

package hidraw

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Scanner finds and opens the FIDO hidraw nodes for the device broker (27 HB-2). Every call runs the checks again:
// a node may disappear, be renumbered or be replaced by another device between two calls.
type Scanner struct {
	c    checker
	sys  string // /sys/class/hidraw
	dev  string // /dev
	open func(path string) (*os.File, error)
	name func(f *os.File) (string, error)
}

// NewScanner returns the scanner of this system.
func NewScanner() *Scanner {
	return &Scanner{c: system, sys: sysHidraw, dev: devDir, open: openNode, name: rawName}
}

// openNode opens a hidraw node read-write and non-blocking (os adds O_CLOEXEC).
func openNode(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0) //nolint:gosec // G304: /dev/hidrawN from sysfs
}

// rawName returns the product name of HIDIOCGRAWNAME.
func rawName(f *os.File) (string, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return "", err
	}
	var name string
	var nerr error
	cerr := raw.Control(func(fd uintptr) { name, nerr = unix.IoctlHIDGetRawName(int(fd)) })
	return name, errors.Join(cerr, nerr)
}

// Nodes returns the nodes that pass 27 HB-2 1 and 2: the report descriptor in sysfs declares the FIDO usage and the
// resolved sysfs node lies below /sys/devices but not below /sys/devices/virtual. The second result holds the
// reason for every FIDO node that fails 2, for the broker's log; nodes of other HID devices are skipped silently.
func (s *Scanner) Nodes() ([]Node, []error) {
	names, err := fidoDevices(s.sys)
	if err != nil {
		return nil, []error{err}
	}
	var out []Node
	var refusals []error
	for _, n := range names {
		// A node that vanished since the directory was read resolves to nothing and fails the check.
		path, _ := filepath.EvalSymlinks(filepath.Join(s.sys, n))
		if err := s.c.physical(path); err != nil {
			refusals = append(refusals, fmt.Errorf("%s: %w", n, err))
			continue
		}
		out = append(out, Node{Name: n, Path: path})
	}
	return out, refusals
}

// Open opens the node and runs the checks of 27 HB-2 3 on the open descriptor (HB-3 1–4): a USB hidraw device with
// the FIDO usage that is still the device Nodes found (the same sysfs node). A refused node is closed; the error
// wraps ctap.ErrDevice.
func (s *Scanner) Open(n Node) (*os.File, error) {
	if filepath.Base(n.Name) != n.Name {
		return nil, refused("bad node name")
	}
	f, err := s.open(filepath.Join(s.dev, n.Name))
	if err != nil {
		return nil, err
	}
	path, err := s.c.inspectFile(f)
	if err == nil && path != n.Path {
		err = refused("device changed")
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Product returns the product name of an open node (HIDIOCGRAWNAME), a hint for the user only (27 HB-1).
func (s *Scanner) Product(f *os.File) (string, error) { return s.name(f) }
