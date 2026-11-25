// Package hidraw opens the FIDO2 security keys under /dev/hidraw* on Linux as ctap.Conn (spec/05 SK-2, SK-10): it
// finds them by the FIDO usage in the report descriptor under /sys/class/hidraw and reads and writes 64-byte
// reports. It is the only platform code of the CTAP2 client; other systems report ctap.ErrUnsupported and use their
// platform APIs instead (OI-230).
package hidraw
