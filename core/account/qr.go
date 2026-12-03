package account

import (
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// PairingQRPrefix starts the payload of a pairing QR code (05 PR-9). It separates a pairing code from the other codes
// of the same format (recovery and confirmation codes, 01 §10): a QR code of those is never taken as a pairing code.
const PairingQRPrefix = "SYMBOLON:PAIR:"

// PairingQR returns the QR payload of a pairing code (05 PR-9): PairingQRPrefix and the code in its canonical text
// form (28 symbols in 7 groups of 4 joined by "-"), 48 characters of the QR alphanumeric set. A code that does not
// parse fails with the error of crypto.ParseCode.
func PairingQR(code string) (string, error) {
	c, err := crypto.ParseCode(code)
	if err != nil {
		return "", err
	}
	return PairingQRPrefix + must(crypto.FormatCode(c)), nil
}

// PairingCodeFromQR returns the pairing code of a scanned QR payload (05 PR-9). Only exactly PairingQRPrefix followed
// by a canonical code text with a valid checksum is accepted: no lower case, no CD-1 mapping, no other separators or
// characters. Everything else is ErrPairing, before any request.
func PairingCodeFromQR(payload string) (string, error) {
	code, ok := strings.CutPrefix(payload, PairingQRPrefix)
	if !ok {
		return "", ErrPairing
	}
	c, err := crypto.ParseCode(code)
	if err != nil {
		return "", wrapErr(ErrPairing, err)
	}
	if must(crypto.FormatCode(c)) != code {
		return "", ErrPairing // parsed, but not in the canonical form a device shows
	}
	return code, nil
}

// Authority returns the id of the new device's authority in a verified request (the id U names): the app shows the
// request and approves only the one it showed (05 PR-10).
func (r *PairingRequest) Authority() logs.ID { return r.up.Authority }

// PairingID returns the rendezvous id of a verified request (05 §3 step 1), to which E uploads its response.
func (r *PairingRequest) PairingID() logs.ID { return r.pid }
