package tpm2

import (
	"errors"
	"io/fs"
	"os"
)

// DevicePath is the TPM device of Linux behind the kernel's resource manager: every open descriptor gets its own
// view of transient objects and sessions, and the kernel flushes them when it is closed.
const DevicePath = "/dev/tpmrm0"

// Device is an open TPM device node.
type Device struct {
	f *os.File
}

// OpenDevice opens the TPM device at path for reading and writing. A missing node is ErrNoDevice, one the process
// may not open (on Fedora and Debian it is root:tss 0660) ErrPermission.
func OpenDevice(path string) (*Device, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // G304: the device path is a constant of the caller
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoDevice
	}
	if errors.Is(err, fs.ErrPermission) {
		return nil, ErrPermission
	}
	if err != nil {
		return nil, err
	}
	return &Device{f: f}, nil
}

// Send writes one command and reads its response (the driver answers a read with the whole response).
func (d *Device) Send(cmd []byte) ([]byte, error) {
	if _, err := d.f.Write(cmd); err != nil {
		return nil, err
	}
	buf := make([]byte, MaxResponse)
	n, err := d.f.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// Close closes the device; the resource manager flushes what this descriptor left in the TPM.
func (d *Device) Close() error { return d.f.Close() }
