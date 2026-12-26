package mobile

import (
	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Pairing a new device from this one (05 §3 steps 3–4, OI-89): the user types the code the new device shows or scans
// its QR code (PR-9); this app fetches and verifies the request, shows the new device's name and adds exactly that
// device after the user confirmed (PR-10).

// PairingQR returns the QR payload of a pairing code (05 PR-9): "SYMBOLON:PAIR:" and the code in its canonical form.
func PairingQR(code string) (string, error) {
	qr, err := account.PairingQR(code)
	if err != nil {
		return "", vaultapp.CodeInvalid
	}
	return qr, nil
}

// PairingRequest is a verified pairing request: the new device's name (control and bidirectional formatting
// characters shown as escapes of their code points), its key storage ("hardware" or "software") and its authority id.
type PairingRequest struct {
	AuthorityID string
	Name        string
	Storage     string
}

func pairingRequest(v vaultapp.PairingRequestView, err error) (*PairingRequest, error) {
	if err != nil {
		return nil, err
	}
	return &PairingRequest{AuthorityID: v.AuthorityID, Name: v.Name, Storage: v.Storage}, nil
}

// ExpectPairing opens the account's pairing window for 10 minutes (05 PR-11). The app calls it when the user opens
// "add device": the server accepts the new device's request only while the window is open.
func (x *App) ExpectPairing() error { return x.b.ExpectPairing() }

// ReceivePairing fetches and verifies the request of a typed pairing code and keeps it until ApprovePairing or
// DeclinePairing; a lock discards it. A code is used once on this device.
func (x *App) ReceivePairing(code string) (*PairingRequest, error) {
	return pairingRequest(x.b.ReceivePairing(code))
}

// ReceivePairingQR is ReceivePairing for the payload of a scanned QR code; only the exact payload a device shows is
// accepted (CodeInvalid before any request otherwise).
func (x *App) ReceivePairingQR(payload string) (*PairingRequest, error) {
	return pairingRequest(x.m.ReceivePairingQR(payload))
}

// ApprovePairing adds the device of the kept request if its authority id is authorityID (the request shown).
func (x *App) ApprovePairing(authorityID string) error { return x.b.ApprovePairing(authorityID) }

// DeclinePairing discards the kept request.
func (x *App) DeclinePairing() error { return x.b.DeclinePairing() }
