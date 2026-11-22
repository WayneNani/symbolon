package crypto

import (
	"regexp"
	"testing"
)

func TestSafetyNumber(t *testing.T) {
	var a, b Kid
	a[0], b[0] = 1, 2
	ab, ba := SafetyNumber(a, b), SafetyNumber(b, a)
	if ab != ba {
		t.Fatalf("order dependent: %s vs %s", ab, ba)
	}
	if !regexp.MustCompile(`^\d{5}( \d{5}){11}$`).MatchString(ab) {
		t.Fatalf("format: %q", ab)
	}
	var c Kid
	c[31] = 1
	if SafetyNumber(a, c) == ab {
		t.Fatal("different pair, same number")
	}
	if SafetyNumber(a, a) == ab {
		t.Fatal("self pair equals other pair")
	}
}
