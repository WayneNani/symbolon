package items

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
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

// vecReaderAuthority answers the log questions of one item.json vector: the epoch at vault_log, the author's
// identity and whether the author may write.
type vecReaderAuthority struct {
	epoch      uint64
	bundle     *crypto.Bundle
	authorised bool
}

var errVecNoWrite = errors.New("vector: author without write right")

func (a vecReaderAuthority) VaultEpoch(ID, LogRef) (uint64, error) { return a.epoch, nil }

func (a vecReaderAuthority) Writer(ID, LogRef, Author) (Identity, error) {
	if !a.authorised {
		return Identity{}, errVecNoWrite
	}
	return Identity{Bundle: a.bundle}, nil
}

func (a vecReaderAuthority) Barriers(ID) ([]Barrier, error) { return nil, nil }

type vecReaderKeys struct{ tk crypto.Secret }

func (k vecReaderKeys) TK(ID, uint64) (crypto.Secret, error) { return k.tk, nil }

// TestItemVectors checks spec/test-vectors/item.json (04 §1): Reader.Open opens each positive blob to the
// plaintext and blob hash of the vector and rejects each negative one with its error class.
func TestItemVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "test-vectors", "item.json"))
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
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	unhex := func(t *testing.T, s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	classes := map[string]error{"integrity": ErrIntegrity, "epoch": ErrEpoch, "unauthorised": errVecNoWrite}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			in := v.Input
			author, err := crypto.AuthorityKeysFromSeed(unhex(t, in["author_seed"]))
			if err != nil {
				t.Fatal(err)
			}
			epoch, err := strconv.ParseUint(in["epoch"], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			r := Reader{
				Authority: vecReaderAuthority{epoch: epoch, bundle: author.Bundle(), authorised: in["authorised"] == "true"},
				Keys:      vecReaderKeys{tk: unhex(t, in["tk"])},
			}
			rev, err := openBlob(&r, ID(unhex(t, in["vault"])), unhex(t, in["blob"]))
			if !v.Valid {
				want, ok := classes[v.Error]
				if !ok {
					t.Fatalf("unknown error class %q", v.Error)
				}
				if !errors.Is(err, want) {
					t.Fatalf("error = %v, want %v", err, want)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid vector rejected: %v", err)
			}
			if !bytes.Equal(rev.plain, unhex(t, v.Output["plain"])) {
				t.Fatalf("plain = %x, want %s", rev.plain, v.Output["plain"])
			}
			if !bytes.Equal(rev.Hash[:], unhex(t, v.Output["hash"])) {
				t.Fatalf("hash = %x, want %s", rev.Hash, v.Output["hash"])
			}
		})
	}
}
