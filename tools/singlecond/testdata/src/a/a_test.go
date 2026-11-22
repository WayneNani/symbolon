package a

import "testing"

func TestF(t *testing.T) {
	if f(true, false, false, 0) != 1 && t != nil { // test files are not checked
		t.Fatal("f")
	}
}
