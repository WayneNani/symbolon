package sync_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// oneAccount resolves the only account of the vectors.
type oneAccount struct{ log *logs.AccountLog }

func (r oneAccount) Account(id logs.ID) (*logs.AccountLog, error) {
	if id != r.log.Account() {
		return nil, errBoom
	}
	return r.log, nil
}

func (r oneAccount) Org(logs.OrgRef) (*logs.OrgLog, error) { return nil, errBoom }

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	ok(t, err)
	return b
}

// unhexList decodes a CBOR array of byte strings.
func unhexList(t *testing.T, s string) [][]byte {
	t.Helper()
	var out [][]byte
	ok(t, cbor.Unmarshal(unhex(t, s), &out))
	return out
}

func decodeLog(t *testing.T, raw [][]byte) []*logs.Entry {
	t.Helper()
	out := make([]*logs.Entry, 0, len(raw))
	for _, b := range raw {
		e, err := logs.Decode(b)
		ok(t, err)
		out = append(out, e)
	}
	return out
}

// TestVaultLogVectors checks spec/test-vectors/vault-log.json (03 VL-11, VL-12, 04 HD-11) as its notes describe.
func TestVaultLogVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "test-vectors", "vault-log.json"))
	ok(t, err)
	var f struct {
		Common  map[string]string `json:"common"`
		Vectors []struct {
			Name   string            `json:"name"`
			Input  map[string]string `json:"input"`
			Output map[string]string `json:"output"`
			Valid  bool              `json:"valid"`
			Error  string            `json:"error"`
		} `json:"vectors"`
	}
	ok(t, json.Unmarshal(raw, &f))
	signer, err := crypto.AuthorityKeysFromSeed(unhex(t, f.Common["signer_seed"]))
	ok(t, err)
	entries := decodeLog(t, unhexList(t, f.Common["account_log"]))
	acctLog, err := logs.ReplayAccount(entries[0].Log.ID, entries)
	ok(t, err)
	res, vault := oneAccount{acctLog}, logs.ID(unhex(t, f.Common["vault"]))
	classes := map[string]error{"malformed": logs.ErrMalformed, "fork": items.ErrFork, "missing": items.ErrMissing}
	seen := map[string]int{}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			if in := v.Input["entry"]; in != "" {
				seen["entry"]++
				checkEntryVector(t, signer.Bundle(), unhex(t, in), v.Output)
				return
			}
			seen[v.Error]++
			chain := []items.Step{}
			for _, b := range unhexList(t, v.Input["heads"]) {
				chain = append(chain, items.Step{Head: b, Changes: []items.Triple{}})
			}
			l, err := logs.ReplayVault(vault, res, decodeLog(t,
				append([][]byte{unhex(t, f.Common["genesis"])}, unhexList(t, v.Input["vault_log"])...)))
			if err == nil {
				a := sync.NewAuthority(res)
				a.AddVault(l)
				_, err = items.NewVaultState(items.ID(vault)).AcceptChain(&items.Reader{Authority: a}, chain, items.BlobMap{})
			}
			if v.Valid {
				ok(t, err)
				return
			}
			if class := classes[v.Error]; class == nil || !errors.Is(err, class) {
				t.Fatalf("got %v, want %q", err, v.Error)
			}
		})
	}
	if seen["entry"] != 10 || seen[""] == 0 || seen["malformed"] == 0 || seen["fork"] == 0 || seen["missing"] == 0 {
		t.Fatalf("vectors %v", seen)
	}
}

func checkEntryVector(t *testing.T, signer *crypto.Bundle, raw []byte, out map[string]string) {
	t.Helper()
	e, err := logs.Decode(raw)
	ok(t, err)
	ok(t, crypto.Verify(signer, logs.SignatureLabel(logs.KindVault), e.Core(), e.Sigs[0].Sig.S))
	hash := e.Hash()
	var body map[string]logs.RawCBOR
	ok(t, cbor.Unmarshal(e.Body, &body))
	if e.V != 3 || out["v"] != "3" || e.Type != out["type"] || hex.EncodeToString(hash[:]) != out["hash"] ||
		hex.EncodeToString(body["head"]) != out["head"] {
		t.Fatalf("version %d, type %s, hash %x, head %x", e.V, e.Type, hash, body["head"])
	}
}
