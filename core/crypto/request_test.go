package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRequestRoundTrip(t *testing.T) {
	k := GenerateRequestKey()
	info, aad, pt := []byte("info"), []byte("aad"), []byte("the secret")
	enc, ct, err := RequestSeal(k.Public(), info, aad, pt)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != RequestEncSize || len(ct) != len(pt)+16 {
		t.Fatalf("sizes: enc %d ct %d", len(enc), len(ct))
	}
	got, err := RequestOpen(k, enc, info, aad, ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("open: %q %v", got, err)
	}
	again, err := RequestKeyFromBytes(k.Bytes())
	if err != nil || !bytes.Equal(again.Public(), k.Public()) {
		t.Fatalf("from bytes: %v", err)
	}
	if got, err := RequestOpen(again, enc, info, aad, ct); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("open with restored key: %v", err)
	}
}

func TestRequestRejects(t *testing.T) {
	k, other := GenerateRequestKey(), GenerateRequestKey()
	info, aad := []byte("info"), []byte("aad")
	enc, ct, err := RequestSeal(k.Public(), info, aad, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RequestKeyFromBytes(make([]byte, 31)); !errors.Is(err, ErrKeySize) {
		t.Errorf("short key: %v", err)
	}
	for name, pub := range map[string][]byte{"short": k.Public()[:31], "long": append(k.Public(), 0),
		"zero (small order)": make([]byte, 32), "one (small order)": append([]byte{1}, make([]byte, 31)...)} {
		if _, _, err := RequestSeal(pub, info, aad, nil); !errors.Is(err, ErrPublicKey) {
			t.Errorf("%s public key: %v", name, err)
		}
	}
	cases := []struct {
		name               string
		key                *RequestKey
		enc, info, aad, ct []byte
	}{
		{"other key", other, enc, info, aad, ct},
		{"other info", k, enc, []byte("other"), aad, ct},
		{"other aad", k, enc, info, []byte("other"), ct},
		{"flipped ct", k, enc, info, aad, flip(ct, 0)},
		{"flipped tag", k, enc, info, aad, flip(ct, -1)},
		{"truncated ct", k, enc, info, aad, ct[:len(ct)-1]},
		{"flipped enc", k, flip(enc, 3), info, aad, ct},
		{"short enc", k, enc[:31], info, aad, ct},
		{"small-order enc", k, make([]byte, 32), info, aad, ct},
	}
	for _, c := range cases {
		if _, err := RequestOpen(c.key, c.enc, c.info, c.aad, c.ct); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestRequestKeyRedacted(t *testing.T) {
	k := GenerateRequestKey()
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %x %s", k, k, k, k, k), k.String(), k.GoString(),
		fmt.Sprint(*k)} {
		if strings.Contains(s, "0x") || !strings.Contains(s, Redacted) {
			t.Errorf("printed %q", s)
		}
	}
}
