package filelock

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestTry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	release, err := Try(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock file: %v, %v", fi, err)
	}
	if _, err := Try(path); !errors.Is(err, ErrHeld) {
		t.Fatalf("second lock: %v", err)
	}
	release()
	again, err := Try(path)
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	again()
	if _, err := Try(filepath.Join(path, "x")); err == nil || errors.Is(err, ErrHeld) {
		t.Fatalf("a path that cannot be opened: %v", err)
	}
}

func TestTryFails(t *testing.T) {
	broken := errors.New("no locks here")
	lockFile = func(*os.File) error { return broken }
	t.Cleanup(func() { lockFile = lock })
	if _, err := Try(filepath.Join(t.TempDir(), "lock")); !errors.Is(err, broken) {
		t.Fatalf("a failing system call: %v", err)
	}
}

// TestOtherProcess: the lock excludes another process, and the system drops it when its holder is killed.
func TestOtherProcess(t *testing.T) {
	if path := os.Getenv("FILELOCK_HOLD"); path != "" {
		if _, err := Try(path); err != nil {
			os.Exit(3)
		}
		_, _ = os.Stdout.WriteString("held\n")
		_, _ = os.Stdin.Read(make([]byte, 1)) // until the parent kills it
		os.Exit(0)
	}
	path := filepath.Join(t.TempDir(), "lock")
	cmd := exec.Command(os.Args[0], "-test.run=^TestOtherProcess$")
	cmd.Env = append(os.Environ(), "FILELOCK_HOLD="+path)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Read(make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if _, err := Try(path); !errors.Is(err, ErrHeld) {
		t.Errorf("while the other process holds it: %v", err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	release, err := Try(path)
	if err != nil {
		t.Fatalf("after the other process died: %v", err)
	}
	release()
}
