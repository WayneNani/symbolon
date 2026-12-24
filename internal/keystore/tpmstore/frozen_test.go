package tpmstore_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/internal/keystore/tpmstore"
	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
)

// TestFrozen (07 KS-19): the files of every earlier state open with their TPM and PIN, also after this version has
// replaced them, and a wrong PIN or another TPM leaves them alone.
func TestFrozen(t *testing.T) {
	states, err := filepath.Glob("testdata/*/" + swtpm.StateFile)
	if err != nil || len(states) == 0 {
		t.Fatalf("no frozen state: %v", err)
	}
	for _, state := range states {
		t.Run(filepath.Base(filepath.Dir(state)), func(t *testing.T) {
			read := func(path string) []byte {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			frozen := filepath.Dir(state)
			name := "tpm-" + frozenID
			file, secret := read(filepath.Join(frozen, name)), read(filepath.Join(frozen, frozenSecret))
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, file, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			s := swtpm.StartFrom(t, read(state))
			if _, err := frozenStore(s, dir, "another-test-pin").Load(ctx, frozenID); !errors.Is(err, tpmstore.ErrWrongPIN) {
				t.Fatalf("wrong PIN: %v", err)
			}
			if _, err := frozenStore(swtpm.Start(t), dir, frozenPIN).Load(ctx, frozenID); err == nil {
				t.Fatal("opened by another TPM")
			}
			if !bytes.Equal(read(path), file) {
				t.Fatal("a failed unlock changed the file")
			}
			for range 2 { // the first one may replace the file
				if got, err := frozenStore(s, dir, frozenPIN).Load(ctx, frozenID); err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("not the frozen platform secret: %v", err)
				}
			}
		})
	}
}
