package testvectors

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"
)

var update = flag.Bool("update", false, "rewrite spec/test-vectors with the generator output")

const vectorDir = "../../spec/test-vectors"

func generate(t *testing.T) map[string][]byte {
	t.Helper()
	files, err := Generate(func(seed uint64) { cryptotest.SetGlobalRandom(t, seed) })
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// TestVectorsAreCurrent fails if the committed vectors differ from the generator output. Run with -update to
// rewrite them.
func TestVectorsAreCurrent(t *testing.T) {
	files := generate(t)
	for name, want := range files {
		path := filepath.Join(vectorDir, name)
		if *update {
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run: go test ./internal/testvectors -run TestVectorsAreCurrent -update)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale (run: go test ./internal/testvectors -run TestVectorsAreCurrent -update)", name)
		}
	}
}

// TestGeneratorIsDeterministic guards the -update workflow: two runs produce identical files.
func TestGeneratorIsDeterministic(t *testing.T) {
	a, b := generate(t), generate(t)
	for name := range a {
		if !bytes.Equal(a[name], b[name]) {
			t.Errorf("%s differs between runs", name)
		}
	}
}
