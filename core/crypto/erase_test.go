package crypto

import "testing"

// TestErase: Erase runs f once, before it returns, and a panic of f reaches the caller (MH-1).
func TestErase(t *testing.T) {
	n := 0
	Erase(func() { n++ })
	if n != 1 {
		t.Fatalf("f ran %d times", n)
	}
	defer func() {
		if recover() != invariantPanic {
			t.Fatal("the panic of f did not reach the caller")
		}
	}()
	Erase(func() { panic(invariantPanic) })
	t.Fatal("Erase returned after a panic")
}
