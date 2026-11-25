package oidc

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestVectors checks the derivations against spec/test-vectors/idp.json (engineering rule 7).
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../spec/test-vectors/idp.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name          string
			Input, Output map[string]string
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) != 5 {
		t.Fatalf("%d vectors", len(f.Vectors))
	}
	for _, v := range f.Vectors {
		var got, want string
		switch {
		case v.Input["session_key"] != "":
			k, _ := hex.DecodeString(v.Input["session_key"])
			got, want = Nonce(k), v.Output["nonce"]
		case v.Input["verifier"] != "":
			got, want = Challenge(v.Input["verifier"]), v.Output["challenge"]
		default:
			s := Subject(v.Input["issuer"], v.Input["sub"])
			got, want = hex.EncodeToString(s[:]), v.Output["subject"]
		}
		if got != want {
			t.Errorf("%s: %s, want %s", v.Name, got, want)
		}
	}
}
