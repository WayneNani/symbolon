package directory_test

import (
	"testing"

	"github.com/WayneNani/symbolon/internal/directory"
)

func FuzzParseList(f *testing.F) {
	f.Add([]byte("# team\nalice\nBob\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		names, err := directory.ParseList(b)
		if err == nil {
			if len(names) > directory.MaxMembers {
				t.Fatal("too many names accepted")
			}
		}
	})
}
