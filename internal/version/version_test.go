package version

import "testing"

func TestDescribe(t *testing.T) {
	v, c := Version, Commit
	t.Cleanup(func() { Version, Commit = v, c })
	Version, Commit = "dev", ""
	if got := Describe(); got != "dev (commit unknown)" {
		t.Fatalf("Describe() = %q", got)
	}
	Version, Commit = "1.2.3", "0123456789abcdef0123456789abcdef01234567"
	if got := Describe(); got != "1.2.3 (commit 0123456789abcdef0123456789abcdef01234567)" {
		t.Fatalf("Describe() = %q", got)
	}
}
