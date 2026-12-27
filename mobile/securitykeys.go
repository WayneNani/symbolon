package mobile

import (
	"context"

	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Security keys on the phone (05 SK-2, OI-344): the app passes the HID reports of a key on the USB port through, everything
// else (CTAP2, the PIN protocol, the ceremonies) is internal/ctap, as on the desktop. A key signs in a new phone and becomes a
// passkey of the account; what opens the phone is its KeyStore.

// SecurityKeys are the HID interfaces of the USB devices that the user lets the app use.
type SecurityKeys interface {
	Count() int
	// Open opens interface i for this app alone.
	Open(i int) (SecurityKey, error)
}

// SecurityKey is an open HID interface.
type SecurityKey interface {
	// Descriptor returns the HID report descriptor; only an interface that declares the FIDO usage gets a report (05 SK-2).
	Descriptor() ([]byte, error)
	// Write sends an output report of 64 bytes.
	Write(report []byte) error
	// Read returns the next input report, empty if none came within timeoutMillis. No report gets lost between two calls.
	Read(timeoutMillis int) ([]byte, error)
	Close() error
}

// readMillis is how long one Read waits: a cancelled ceremony ends after it.
const readMillis = 200

// keyOpener opens the FIDO interfaces of keys; an interface that fails is skipped, as ctap.OpenAll does.
func keyOpener(keys SecurityKeys) ctap.Opener {
	return func() ([]ctap.Conn, error) {
		var out []ctap.Conn
		for i := range keys.Count() {
			k, err := keys.Open(i)
			if err != nil {
				continue
			}
			if d, err := k.Descriptor(); err != nil || !ctap.IsFIDO(d) {
				_ = k.Close()
				continue
			}
			out = append(out, keyConn{k})
		}
		return out, nil
	}
}

// keyConn adapts a SecurityKey to ctap.Conn.
type keyConn struct{ k SecurityKey }

func (c keyConn) WriteReport(p []byte) error { return c.k.Write(p) }
func (c keyConn) Close() error               { return c.k.Close() }

func (c keyConn) ReadReport(ctx context.Context) ([]byte, error) {
	for ctx.Err() == nil {
		if p, err := c.k.Read(readMillis); err != nil || len(p) > 0 {
			return p, err
		}
	}
	return nil, ctx.Err()
}

// AddSecurityKey registers the one connected key as a passkey of the account: two touches. pin is that of the key ("": code
// "pin-required" if it needs one). With code "security-key-unconfirmed" nothing was added: the origin of the key is not
// confirmed; if the user wants it nevertheless, the app calls again with anyway.
func (x *App) AddSecurityKey(pin, name string, anyway bool) error {
	return x.m.AddSecurityKey(pin, name, anyway)
}

// CancelSecurityKey ends AddSecurityKey while it waits for the key (code "cancelled"); the key stops blinking.
func (x *App) CancelSecurityKey() { x.m.CancelSecurityKey() }

// StartKeySignIn prepares joining an account with a security key that is a passkey of it; CancelSetup drops it.
func (x *App) StartKeySignIn(server, handle, deviceName, rpID string) error {
	return x.m.StartKeySignIn(vaultapp.RecoveryRequest{Server: server, Handle: handle, DeviceName: deviceName, RPID: rpID})
}

// FinishKeySignIn joins with the one connected key (one touch) and unlocks; the device only reads until it is confirmed.
func (x *App) FinishKeySignIn(pin string) error { return x.b.FinishKeySignIn(pin) }
