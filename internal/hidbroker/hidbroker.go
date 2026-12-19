// Package hidbroker is the FIDO device broker of the desktop Flatpak and its client (spec/27): the broker opens the
// hidraw nodes of FIDO security keys and passes their file descriptors over the session bus; everything CTAP stays
// in the app, which checks every descriptor it receives (27 HB-3, internal/ctap/hidraw.FromFD). Nothing secret
// crosses the bus.
package hidbroker

import "time"

// D-Bus names of the broker (27 HB-1).
const (
	// Name is the well-known bus name, a sub-name of the app id.
	Name = "space.symbolon.Desktop.Hid"
	// Path is the object path.
	Path = "/space/symbolon/Desktop/Hid"
	// Interface has the two methods ListFIDODevices and OpenFIDODevice and nothing else.
	Interface = "space.symbolon.Desktop.Hid1"

	methodList = Interface + ".ListFIDODevices"
	methodOpen = Interface + ".OpenFIDODevice"

	// errUnknownDevice: the id is unknown or its device is gone.
	errUnknownDevice = Interface + ".Error.UnknownDevice"
	// errRefused: the device failed the checks of HB-2 3 or could not be opened (the reason goes to the log only).
	errRefused = Interface + ".Error.Refused"
)

// Limits of 27 HB-1.
const (
	// MaxDevices is the most devices ListFIDODevices returns and the client opens.
	MaxDevices = 8
	// maxProductName is the longest product name in bytes.
	maxProductName = 128
	// IdleTimeout ends the broker after the last call.
	IdleTimeout = 60 * time.Second
)

// Device is one entry of ListFIDODevices (D-Bus signature (ss)).
type Device struct {
	// ID is opaque: 16 random bytes in hex, valid for the broker's lifetime.
	ID string
	// Name is the product name, a hint only.
	Name string
}
