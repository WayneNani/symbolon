package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestTPMAuthValue(t *testing.T) {
	a := TPMAuthValue("0123456789abcdef0123456789abcdef", []byte("123456"))
	k, err := HKDF([]byte("123456"), []byte("0123456789abcdef0123456789abcdef"), Label("tpm-pin"), 16)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != hex.EncodeToString(k) || string(a) != "2ace1dcbad80fdb23ba47d77fa726ed0" ||
		bytes.IndexByte(a, 0) >= 0 {
		t.Fatalf("authValue %s", a)
	}
	if bytes.Equal(a, TPMAuthValue("0123456789abcdef0123456789abcdee", []byte("123456"))) {
		t.Fatal("store id ignored")
	}
}
