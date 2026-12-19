package hidbroker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
)

// callTimeout bounds the two calls of one ceremony start, D-Bus activation of the broker included.
const callTimeout = 15 * time.Second

// Desktop returns the opener of the desktop app (27 HB-5). Outside the Flatpak sandbox (FLATPAK_ID unset) it opens
// /dev/hidraw* only, like the CLI (27 §1). Inside it first tries /dev/hidraw* (this works after the documented
// emergency override --device=all) and then the broker.
func Desktop(getenv func(string) string) ctap.Opener {
	if getenv("FLATPAK_ID") == "" {
		return hidraw.System
	}
	return chain(hidraw.System, Broker())
}

// chain tries direct, then broker. Without a key, a refused descriptor of the direct path (ctap.ErrDevice, with its
// reason) is reported first. When the direct path found no FIDO node at all (sysfs is visible in the sandbox, 27
// HB-3), no key is plugged in: an unreachable broker does not matter then, and the result is "no security key".
// Otherwise the broker's error counts; an error of the direct path alone is expected in the sandbox (no
// /dev/hidraw*) and dropped.
func chain(direct, broker ctap.Opener) ctap.Opener {
	return func() ([]ctap.Conn, error) {
		conns, derr := direct()
		if len(conns) > 0 {
			return conns, nil
		}
		conns, berr := broker()
		switch {
		case len(conns) > 0:
			return conns, nil
		case errors.Is(derr, ctap.ErrDevice):
			return nil, derr
		case derr == nil && errors.Is(berr, ctap.ErrBrokerUnavailable):
			return nil, nil
		}
		return nil, berr
	}
}

// Broker returns the opener that asks the device broker on the session bus for the connected security keys
// (27 HB-4): it lists them and opens each once; every descriptor passes hidraw.FromFD (HB-3).
func Broker() ctap.Opener {
	c := client{connect: func() (*dbus.Conn, error) { return dbus.ConnectSessionBus() }, fromFD: hidraw.FromFD,
		timeout: callTimeout}
	return c.open
}

type client struct {
	connect func() (*dbus.Conn, error)
	fromFD  func(int) (ctap.Conn, error)
	timeout time.Duration
}

// unavailable wraps a failure to reach the broker.
func unavailable(err error) error { return fmt.Errorf("%w: %w", ctap.ErrBrokerUnavailable, err) }

// openError maps a failed OpenFIDODevice: the broker's own refusals are a refused key, everything else (no reply,
// disconnected, timeout, another bus error) an unavailable broker.
func openError(err error) error {
	var de dbus.Error
	if errors.As(err, &de) && (de.Name == errRefused || de.Name == errUnknownDevice) {
		return fmt.Errorf("%w: the broker did not open it (%s)", ctap.ErrDevice, de.Name)
	}
	return unavailable(err)
}

// closeFDs closes the descriptors of a reply that was not taken (a wrong signature from a broken or squatting peer):
// godbus does not close received descriptors nobody stored.
func closeFDs(body []any) {
	for _, v := range body {
		if fd, ok := v.(dbus.UnixFD); ok {
			_ = os.NewFile(uintptr(fd), "unused").Close() //nolint:gosec // G115: a received descriptor
		}
	}
}

func (c client) open() ([]ctap.Conn, error) {
	conn, err := c.connect()
	if err != nil {
		return nil, unavailable(err)
	}
	// The descriptors stay valid after the connection is closed.
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	obj := conn.Object(Name, Path)
	var devices []Device
	list := obj.CallWithContext(ctx, methodList, 0)
	if err := list.Store(&devices); err != nil {
		closeFDs(list.Body)
		return nil, unavailable(err)
	}
	var out []ctap.Conn
	var last error
	for _, d := range devices[:min(len(devices), MaxDevices)] {
		var fd dbus.UnixFD
		call := obj.CallWithContext(ctx, methodOpen, 0, d.ID)
		if err := call.Store(&fd); err != nil {
			closeFDs(call.Body)
			last = openError(err)
			continue
		}
		conn, err := c.fromFD(int(fd))
		if err != nil {
			last = err
			continue
		}
		out = append(out, conn)
	}
	if len(out) == 0 {
		return nil, last
	}
	return out, nil
}
