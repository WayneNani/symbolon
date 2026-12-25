// Package hidraw opens the USB FIDO2 security keys of the system as ctap.Conn (spec/05 SK-2, SK-10): under
// /dev/hidraw* on Linux, through IOKit on macOS (cgo). It finds them by the FIDO usage in the report descriptor and
// reads and writes 64-byte reports. It is the only platform code of the CTAP2 client; other builds report
// ctap.ErrUnsupported (OI-230).
package hidraw
