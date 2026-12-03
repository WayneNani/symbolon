package account

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// TestPairingQR: the payload of 05 PR-9 is the prefix and the canonical code; only exactly that form is read back.
func TestPairingQR(t *testing.T) {
	code := must(crypto.FormatCode(crypto.GenerateCode()))
	qr, err := PairingQR(strings.ToLower(code)) // typed codes are normalised to the canonical form
	ok(t, err)
	if qr != PairingQRPrefix+code {
		t.Fatalf("payload %q", qr)
	}
	if len(qr) != 48 {
		t.Fatalf("payload length %d", len(qr))
	}
	got, err := PairingCodeFromQR(qr)
	ok(t, err)
	if got != code {
		t.Fatalf("code %q", got)
	}
	if _, err := PairingQR("not a code"); err == nil {
		t.Fatal("QR of an invalid code")
	}
	// The same code is the same pairing: its id derives from the code read back.
	a, err := PairingID(code)
	ok(t, err)
	b, err := PairingID(got)
	ok(t, err)
	if a != b {
		t.Fatal("pairing id")
	}
	// A wrong checksum, the code without or with another prefix (a recovery or confirmation code), lower case, the
	// CD-1 mappings, spaces, missing or extra separators and characters, and over-long payloads are refused.
	last := code[len(code)-1:]
	flip := "0"
	if last == "0" {
		flip = "1"
	}
	bad := []string{
		"",
		code,
		PairingQRPrefix,
		"symbolon:pair:" + code,
		"SYMBOLON:CONFIRM:" + code,
		" " + PairingQRPrefix + code,
		PairingQRPrefix + " " + code,
		PairingQRPrefix + code + " ",
		PairingQRPrefix + code + "\n",
		PairingQRPrefix + strings.ToLower(code),
		PairingQRPrefix + strings.ReplaceAll(code, "-", ""),
		PairingQRPrefix + strings.ReplaceAll(code, "-", " "),
		PairingQRPrefix + code[:len(code)-1] + flip,
		PairingQRPrefix + code + "-",
		PairingQRPrefix + code[:len(code)-1],
		PairingQRPrefix + strings.Repeat(code, 3),
	}
	if strings.ContainsAny(code, "01") {
		bad = append(bad, PairingQRPrefix+strings.NewReplacer("0", "O", "1", "I").Replace(code))
	}
	for _, p := range bad {
		if _, err := PairingCodeFromQR(p); err == nil {
			t.Fatalf("accepted %q", p)
		} else {
			is(t, err, ErrPairing)
		}
	}
}

// TestPairingRequestAuthority: a verified request names the authority id of U.
func TestPairingRequestAuthority(t *testing.T) {
	w, d := newWorld(t)
	n, err := StartPairing(w.account, opts("n"))
	ok(t, err)
	u, mac := n.Upload()
	req, err := d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	if req.Authority() != n.Authority() || req.PairingID() != n.PairingID() {
		t.Fatal("authority")
	}
}

// FuzzPairingCodeFromQR: whatever a camera reads, a code comes back only for a canonical payload, and then it
// round-trips.
func FuzzPairingCodeFromQR(f *testing.F) {
	f.Add(PairingQRPrefix + must(crypto.FormatCode(crypto.GenerateCode())))
	f.Add(PairingQRPrefix)
	f.Add("SYMBOLON:PAIR:0000-0000-0000-0000-0000-0000-0000")
	f.Fuzz(func(t *testing.T, p string) {
		code, err := PairingCodeFromQR(p)
		if err != nil {
			return
		}
		qr, err := PairingQR(code)
		if err != nil {
			t.Fatal(err)
		}
		if qr != p {
			t.Fatalf("%q read back as %q", p, qr)
		}
	})
}
