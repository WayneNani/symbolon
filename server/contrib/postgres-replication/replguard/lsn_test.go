package replguard

import (
	"errors"
	"testing"
)

func TestParseLSN(t *testing.T) {
	good := map[string]LSN{
		"0/0":               0,
		"000000001/0":       1 << 32,
		"0/3000060":         0x3000060,
		"16/B374D848":       0x16_B374D848,
		"ffffffff/ffffffff": 0xFFFFFFFF_FFFFFFFF,
	}
	for s, want := range good {
		got, err := ParseLSN(s)
		if err != nil || got != want {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "0", "/1", "1/", "123456789/0", "0/123456789", "g/0", "0/-1", "+1/0", "0x1/0", "1/2/3"} {
		if _, err := ParseLSN(s); !errors.Is(err, ErrLSN) {
			t.Errorf("%q accepted: %v", s, err)
		}
	}
}

func TestLSNString(t *testing.T) {
	for _, s := range []string{"0/0", "0/3000060", "16/B374D848", "FFFFFFFF/FFFFFFFF"} {
		l, err := ParseLSN(s)
		if err != nil || l.String() != s {
			t.Errorf("%q: %q %v", s, l.String(), err)
		}
	}
}
