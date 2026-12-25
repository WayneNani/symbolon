//go:build cgo

package hidraw

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation
#include <IOKit/IOKitLib.h>
#include <IOKit/hid/IOHIDLib.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

enum { REPORT = 64 }; // ctap.ReportSize

// key is an open device. Its callbacks run on the serial queue q; after activation only they touch fd.
typedef struct {
	IOHIDDeviceRef dev;
	dispatch_queue_t q;
	dispatch_semaphore_t cancelled;
	int fd; // write end of the report pipe, -1 once closed
	uint8_t buf[REPORT];
} key;

// hangup ends the reader with EOF.
static void hangup(key *k) {
	if (k->fd >= 0) close(k->fd);
	k->fd = -1;
}

// on_report passes a report on. A full pipe drops it, as the hidraw driver of Linux does.
static void on_report(void *ctx, IOReturn r, void *dev, IOHIDReportType t, uint32_t id, uint8_t *b, CFIndex n) {
	key *k = ctx;
	if (r != kIOReturnSuccess || n != REPORT) hangup(k);
	else (void)write(k->fd, b, REPORT);
}

static void on_removed(void *ctx, IOReturn r, void *dev) { hangup(ctx); }

// key_open opens s, shared with other programs; its reports go to a duplicate of the pipe end w.
static IOReturn key_open(io_service_t s, int w, key **out) {
	IOHIDDeviceRef dev = IOHIDDeviceCreate(NULL, s);
	if (!dev) return kIOReturnNoDevice;
	IOReturn r = IOHIDDeviceOpen(dev, kIOHIDOptionsTypeNone);
	int fd = r ? -1 : fcntl(w, F_DUPFD_CLOEXEC, 0);
	key *k = fd < 0 ? NULL : calloc(1, sizeof *k);
	if (!k) {
		if (fd >= 0) close(fd);
		CFRelease(dev); // closes it
		return r ? r : kIOReturnNoResources;
	}
	k->dev = dev;
	k->q = dispatch_queue_create("symbolon.ctap", DISPATCH_QUEUE_SERIAL);
	k->cancelled = dispatch_semaphore_create(0);
	k->fd = fd;
	fcntl(fd, F_SETFL, O_NONBLOCK);
	IOHIDDeviceRegisterInputReportCallback(dev, k->buf, REPORT, on_report, k);
	IOHIDDeviceRegisterRemovalCallback(dev, on_removed, k);
	IOHIDDeviceSetDispatchQueue(dev, k->q);
	IOHIDDeviceSetCancelHandler(dev, ^{
		hangup(k);
		dispatch_semaphore_signal(k->cancelled);
	});
	IOHIDDeviceActivate(dev);
	*out = k;
	return kIOReturnSuccess;
}

static IOReturn key_write(key *k, const uint8_t *b) {
	return IOHIDDeviceSetReport(k->dev, kIOHIDReportTypeOutput, 0, b, REPORT);
}

// key_close returns after the last callback.
static void key_close(key *k) {
	IOHIDDeviceCancel(k->dev);
	dispatch_semaphore_wait(k->cancelled, DISPATCH_TIME_FOREVER);
	dispatch_sync(k->q, ^{}); // the cancel handler has returned
	IOHIDDeviceClose(k->dev, kIOHIDOptionsTypeNone);
	CFRelease(k->dev);
	dispatch_release(k->q);
	dispatch_release(k->cancelled);
	free(k);
}

static kern_return_t hid_devices(io_iterator_t *it) {
	return IOServiceGetMatchingServices(MACH_PORT_NULL, IOServiceMatching(kIOHIDDeviceKey), it);
}

// descriptor copies the report descriptor of s to b and returns its size, 0 if there is none or it exceeds max.
static CFIndex descriptor(io_service_t s, uint8_t *b, CFIndex max) {
	CFTypeRef d = IORegistryEntryCreateCFProperty(s, CFSTR(kIOHIDReportDescriptorKey), NULL, 0);
	CFIndex n = 0;
	if (d && CFGetTypeID(d) == CFDataGetTypeID() && CFDataGetLength(d) <= max) {
		n = CFDataGetLength(d);
		CFDataGetBytes(d, CFRangeMake(0, n), b);
	}
	if (d) CFRelease(d);
	return n;
}

// max_input returns the size of the largest input report of s, -1 if unknown.
static int max_input(io_service_t s) {
	CFTypeRef v = IORegistryEntryCreateCFProperty(s, CFSTR(kIOHIDMaxInputReportSizeKey), NULL, 0);
	int n = -1;
	if (v && CFGetTypeID(v) == CFNumberGetTypeID() && !CFNumberGetValue(v, kCFNumberIntType, &n)) n = -1;
	if (v) CFRelease(v);
	return n;
}

// on_usb reports whether s lies below a USB interface in the kernel's device tree.
static int on_usb(io_service_t s) {
	io_registry_entry_t e = s, up;
	IOObjectRetain(e);
	while (!IOObjectConformsTo(e, "IOUSBHostInterface")) {
		kern_return_t r = IORegistryEntryGetParentEntry(e, kIOServicePlane, &up);
		IOObjectRelease(e);
		if (r) return 0;
		e = up;
	}
	IOObjectRelease(e);
	return 1;
}
*/
import "C"

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// maxDescriptor bounds a HID report descriptor (the limit of the Linux kernel).
const maxDescriptor = 4096

// System opens every USB security key with the FIDO usage through IOKit (SK-2). Keys that fail the checks or do not
// open are skipped; if none is usable, the last error is returned. No key is an empty list.
func System() ([]ctap.Conn, error) {
	var it C.io_iterator_t
	if r := C.hid_devices(&it); r != 0 {
		return nil, ioError("list HID devices", r)
	}
	defer C.IOObjectRelease(it)
	var out []ctap.Conn
	var last error
	for s := C.IOIteratorNext(it); s != 0; s = C.IOIteratorNext(it) {
		if isFIDO(s) {
			if c, err := open(s); err != nil {
				last = err
			} else {
				out = append(out, c)
			}
		}
		C.IOObjectRelease(s)
	}
	if len(out) == 0 {
		return nil, last
	}
	return out, nil
}

// FromFD reports ErrUnsupported (27 is Linux only).
func FromFD(int) (ctap.Conn, error) { return nil, ctap.ErrUnsupported }

func isFIDO(s C.io_service_t) bool {
	var b [maxDescriptor]byte
	return ctap.IsFIDO(b[:C.descriptor(s, (*C.uint8_t)(&b[0]), maxDescriptor)])
}

// check refuses software devices and devices whose reports do not fit a CTAPHID packet (SK-2).
func check(s C.io_service_t) error {
	if C.on_usb(s) == 0 {
		return fmt.Errorf("%w: not a USB device", ctap.ErrDevice)
	}
	if n := C.max_input(s); n != ctap.ReportSize {
		return fmt.Errorf("%w: input reports of %d bytes", ctap.ErrDevice, n)
	}
	return nil
}

// device is an open key. IOKit delivers its reports to a pipe, so that a read ends with its context.
type device struct {
	r  *os.File
	mu sync.Mutex // guards k against a write after Close
	k  *C.key
}

func open(s C.io_service_t) (*device, error) {
	if err := check(s); err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer func() { _ = w.Close() }()
	var k *C.key
	if e := C.key_open(s, C.int(w.Fd()), &k); e != 0 { //nolint:gocritic // dupSubExpr sees the code cgo generates
		_ = r.Close()
		return nil, ioError("open the security key", e)
	}
	return &device{r: r, k: k}, nil
}

func (d *device) WriteReport(p []byte) error {
	if len(p) != ctap.ReportSize {
		return ctap.ErrDevice
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.k == nil {
		return os.ErrClosed
	}
	if e := C.key_write(d.k, (*C.uint8_t)(&p[0])); e != 0 {
		return ioError("write to the security key", e)
	}
	return nil
}

// ReadReport reads one report; a removed key is io.EOF.
func (d *device) ReadReport(ctx context.Context) ([]byte, error) { return readReport(ctx, d.r) }

func (d *device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.k == nil {
		return os.ErrClosed
	}
	C.key_close(d.k)
	d.k = nil
	return d.r.Close()
}

func ioError(what string, r C.kern_return_t) error {
	return fmt.Errorf("hidraw: %s: IOReturn %#x", what, uint32(r))
}
