package vaultapp

import (
	"context"
	"fmt"
	"strings"

	"rsc.io/qr"

	"github.com/WayneNani/symbolon/core/account"
)

// QRCode is a QR code to draw: the dark modules as the path of an SVG with Size units a side, quiet zone included.
type QRCode struct {
	Size int    `json:"size"`
	Path string `json:"path"`
}

// quietZone is the white border around a QR code in modules (ISO 18004).
const quietZone = 4

// PairingQR is the QR code of a pairing code that this device shows (05 PR-9), for the camera of a phone of the account.
func (b *Bindings) PairingQR(code string) (QRCode, error) {
	return run(b, func(context.Context) (QRCode, error) { return pairingQR(code) })
}

func pairingQR(code string) (QRCode, error) {
	payload, err := account.PairingQR(code)
	if err != nil {
		return QRCode{}, CodeInvalid
	}
	c, err := qr.Encode(payload, qr.M)
	invariant(err) // 48 characters always fit
	var path strings.Builder
	for y := range c.Size {
		for x := range c.Size {
			if c.Black(x, y) {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+quietZone, y+quietZone)
			}
		}
	}
	return QRCode{Size: c.Size + 2*quietZone, Path: path.String()}, nil
}
