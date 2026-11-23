package agentsock

import (
	"errors"
	"strings"
	"testing"
)

func TestPath(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	long := "/" + strings.Repeat("d", 100)
	cases := []struct {
		name, goos string
		env        func(string) string
		want       string
		err        error
	}{
		{"linux", "linux", env("XDG_RUNTIME_DIR", "/run/user/1000"), "/run/user/1000/symbolon/ssh-agent.sock", nil},
		{"flatpak", "linux", env("XDG_RUNTIME_DIR", "/run/user/1000", "FLATPAK_ID", "org.example.App"),
			"/run/user/1000/app/org.example.App/symbolon/ssh-agent.sock", nil},
		{"no runtime dir", "linux", env("HOME", "/home/a"), "", ErrNoRuntimeDir},
		{"linux too long", "linux", env("XDG_RUNTIME_DIR", long), "", ErrPathTooLong},
		{"darwin", "darwin", env("HOME", "/Users/alice"), "/Users/alice/.symbolon/s/agent.sock", nil},
		{"darwin too long", "darwin", env("HOME", long[:90]), "", ErrPathTooLong},
		{"windows", "windows", env(), "", ErrUnsupported},
	}
	for _, c := range cases {
		got, err := Path(c.env, c.goos)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: %q %v", c.name, got, err)
		}
	}
	// The limits are inclusive.
	if p, err := checkLength(strings.Repeat("p", maxPathLinux), maxPathLinux); err != nil || len(p) != maxPathLinux {
		t.Fatal("path of exactly the limit")
	}
}
