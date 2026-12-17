package releaseflow

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExec(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	out, err := Exec{}.Run(ctx, Cmd{Dir: dir, Name: "sh", Args: []string{"-c", `cat; printf '%s|%s' "$PWD" "$X"`},
		Env: []string{"X=y"}, Stdin: []byte("in|")})
	if top, _ := filepath.EvalSymlinks(dir); err != nil || string(out) != "in|"+top+"|y" {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := (Exec{}).Run(ctx, Cmd{Name: "sh", Args: []string{"-c", "echo oops >&2; exit 3"}}); err == nil ||
		!strings.Contains(err.Error(), "oops") {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "log")
	if out, err := (Exec{}).Run(ctx, Cmd{Name: "sh", Args: []string{"-c", "echo a; echo b >&2"}, Log: log}); err != nil ||
		len(out) != 0 {
		t.Fatal(out, err)
	}
	if b, _ := os.ReadFile(log); string(b) != "a\nb\n" {
		t.Fatalf("%q", b)
	}
	if _, err := (Exec{}).Run(ctx, Cmd{Name: "true", Log: filepath.Join(dir, "no", "log")}); err == nil {
		t.Fatal("no error for an unwritable log")
	}
	var stdout, stderr bytes.Buffer
	e := Exec{Stdin: strings.NewReader("pin"), Stdout: &stdout, Stderr: &stderr}
	if out, err := e.Run(ctx, Cmd{Name: "sh", Args: []string{"-c", "cat; echo e >&2"}, Terminal: true}); err != nil ||
		len(out) != 0 || stdout.String() != "pin" || stderr.String() != "e\n" {
		t.Fatal(out, err, stdout.String(), stderr.String())
	}
}
