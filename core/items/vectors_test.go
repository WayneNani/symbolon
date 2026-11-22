package items

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// vectorAD returns the hex-decoded "ad" input of the named vector in spec/test-vectors/<file>.
func vectorAD(t *testing.T, file, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "test-vectors", file))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name  string            `json:"name"`
			Input map[string]string `json:"input"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, v := range f.Vectors {
		if v.Name == name {
			b, err := hex.DecodeString(v.Input["ad"])
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	t.Fatalf("%s: vector %q not found", file, name)
	return nil
}

func vecID(start byte) ID {
	var id ID
	for i := range id {
		id[i] = start + byte(i)
	}
	return id
}

// TestAttachmentADVectors checks that the AD encodings of core/items equal those of the committed vectors
// (caead.json "attachment chunk", wrap.json "attachment key under ik"; 02 §11 after OI-23).
func TestAttachmentADVectors(t *testing.T) {
	c := attachmentContext{vault: vecID(0xc0), item: vecID(0xd0)}
	att := vecID(0xe0)
	if !bytes.Equal(c.chunkAD(att, 0, false), vectorAD(t, "caead.json", "attachment chunk")) {
		t.Fatal("chunk AD differs from caead.json")
	}
	if !bytes.Equal(c.chunkAD(att, 1, true), vectorAD(t, "caead.json", "last attachment chunk, empty")) {
		t.Fatal("last chunk AD differs from caead.json")
	}
	if !bytes.Equal(c.keyAD(att), vectorAD(t, "wrap.json", "attachment key under ik")) {
		t.Fatal("wrap/att AD differs from wrap.json")
	}
}
