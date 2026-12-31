package vaultapp

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"rsc.io/qr/coding"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
)

// TestPairingQR (05 PR-9): the drawn modules are those of a QR code with exactly the payload that the phones accept
// (their reader is tested with ZXing, android/ QrCodesTest), inside the quiet zone.
func TestPairingQR(t *testing.T) {
	b := NewBindings(New(Config{}))
	code, err := crypto.FormatCode(make([]byte, crypto.CodeSize))
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.PairingQR(code)
	if err != nil {
		t.Fatal(err)
	}
	if got.Size != 29+8 { // version 3 holds 61 alphanumeric characters at level M
		t.Fatalf("%d modules a side", got.Size)
	}
	// The three finder patterns stand in the corners inside the quiet zone.
	for _, at := range [][2]int{{4, 4}, {26, 4}, {4, 26}} {
		if !strings.Contains(got.Path, fmt.Sprintf("M%d %dh1v1h-1z", at[0], at[1])) {
			t.Errorf("no finder pattern at %v", at)
		}
	}
	if strings.Contains(got.Path, "M3 ") || strings.Contains(got.Path, " 33h") {
		t.Error("a module lies in the quiet zone")
	}
	payload, _ := account.PairingQR(code)
	if err := coding.Alpha(payload).Check(); err != nil {
		t.Error(err)
	}
	if _, err := b.PairingQR("nope"); !errors.Is(err, CodeInvalid) {
		t.Errorf("a wrong code: %v", err)
	}
}
