package tpmstore_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/WayneNani/symbolon/internal/keystore/tpmstore"
	"github.com/WayneNani/symbolon/internal/tpm2"
	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
)

// The frozen files: what an earlier state of the program sealed, below testdata/<state>. scripts/versions.sh freeze
// writes them (server/internal/e2e/versions/testdata/README.md); it copies this file into the older tree, so that it
// has to compile there and uses exported names only.
const (
	frozenID  = "00112233445566778899aabbccddeeff"
	frozenPIN = "frozen-test-pin"
	// frozenSecret is the platform secret that came out of Create.
	frozenSecret = "platform-secret"
	// envFreeze is the directory TestFreeze writes to.
	envFreeze = "SYMBOLON_TPM_FREEZE"
)

func frozenStore(tr tpm2.Transport, dir, pin string) tpmstore.Store {
	st := tpmstore.Store{Dir: dir, Open: func() (tpm2.Transport, func() error, error) {
		return tr, func() error { return nil }, nil
	}}
	// The parameters of PIN changed between the states.
	f := reflect.ValueOf(&st).Elem().FieldByName("PIN")
	f.Set(reflect.MakeFunc(f.Type(), func([]reflect.Value) []reflect.Value {
		return []reflect.Value{reflect.ValueOf([]byte(pin)), reflect.Zero(reflect.TypeFor[error]())}
	}))
	return st
}

// TestFreeze writes the files for TestFrozen.
func TestFreeze(t *testing.T) {
	out := os.Getenv(envFreeze)
	if out == "" {
		t.Skip(envFreeze + " is not set")
	}
	states := t.TempDir()
	t.Setenv(swtpm.DirEnv, states)
	secret, err := frozenStore(swtpm.Start(t), out, frozenPIN).Create(context.Background(), frozenID)
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(states, "*", "tpm2-00.permall"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}
	state, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{filepath.Base(files[0]): state, frozenSecret: secret} {
		if err := os.WriteFile(filepath.Join(out, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
