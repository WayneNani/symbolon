package account

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestVectorsPRF checks the passkey vectors of spec/test-vectors/prf.json against PRFInput, the hmac-secret salt
// (PK-2), DeriveAuthorityKeys and BindTag (AB-1, AB-2). The unlock vectors (07 KS-9) are checked by
// internal/vaultapp, which implements them.
func TestVectorsPRF(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "test-vectors", "prf.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name   string            `json:"name"`
			Input  map[string]string `json:"input"`
			Output map[string]string `json:"output"`
			Valid  bool              `json:"valid"`
			Error  string            `json:"error"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, v := range f.Vectors {
		in := v.Input
		switch in["op"] {
		case "passkey":
			checked++
			var acct, auth logs.ID
			copy(acct[:], unhexT(t, in["account"]))
			copy(auth[:], unhexT(t, in["authority"]))
			input := PRFInput(acct, auth)
			eq(t, v.Name+" prf_input", input, v.Output["prf_input"])
			salt := crypto.PRFSalt(input)
			eq(t, v.Name+" salt", salt[:], v.Output["salt"])
			keys, err := crypto.DeriveAuthorityKeys(unhexT(t, in["prf_out"]), auth[:])
			if err != nil {
				t.Fatal(err)
			}
			kid := keys.Kid()
			eq(t, v.Name+" kid", kid[:], v.Output["kid"])
			eq(t, v.Name+" seed", keys.Seed(), v.Output["seed"])
			var g logs.Hash
			copy(g[:], unhexT(t, in["genesis"]))
			kb := BindKey(unhexT(t, in["prf_out"]), auth)
			eq(t, v.Name+" k_bind", kb, v.Output["k_bind"])
			bind := BindTag(kb, acct, g, auth, logs.AuthorityPasskey, atOf(t, in))
			eq(t, v.Name+" bind", bind[:], v.Output["bind"])
		case "bind":
			checked++
			var acct, auth logs.ID
			var g logs.Hash
			copy(acct[:], unhexT(t, in["account"]))
			copy(auth[:], unhexT(t, in["authority"]))
			copy(g[:], unhexT(t, in["genesis"]))
			bind := BindTag(BindKey(unhexT(t, in["prf_out"]), auth), acct, g, auth, logs.AuthorityPasskey, atOf(t, in))
			if v.Valid || bytes.Equal(bind[:], unhexT(t, in["bind"])) {
				t.Errorf("%s: the binding tag matches (AB-2)", v.Name)
			}
		}
	}
	if checked != 4 {
		t.Fatalf("checked %d passkey vectors", checked)
	}
}

// atOf reads the at of a binding tag (02 §3.4) from the inputs at_seq (decimal) and at_hash.
func atOf(t *testing.T, in map[string]string) logs.LogRef {
	t.Helper()
	var at logs.LogRef
	if _, err := fmt.Sscan(in["at_seq"], &at.Seq); err != nil {
		t.Fatal(err)
	}
	copy(at.Hash[:], unhexT(t, in["at_hash"]))
	return at
}

func unhexT(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(errors.Join(errors.New(s), err))
	}
	return b
}

func eq(t *testing.T, what string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Errorf("%s: got %x, want %s", what, got, want)
	}
}
