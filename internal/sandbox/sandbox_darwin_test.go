//go:build cgo

package sandbox

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The tests start this test binary as a probe that applies the sandbox and then tries what a compromised parser would
// try (spec/11 IE-2, IE-3, IE-6).

func TestMain(m *testing.M) {
	if mode := os.Getenv("SANDBOX_PROBE"); mode != "" {
		probe(mode)
		return
	}
	os.Exit(m.Run())
}

func probe(mode string) {
	level := "none"
	if mode != "open" {
		l, err := Apply(Limits{CPUSeconds: 2, Memory: 256 << 20, Files: 64}, false)
		if err != nil {
			panic(err)
		}
		level = l.String()
	}
	switch mode {
	case "orphan":
		time.Sleep(30 * time.Second)
		return
	case "cpu":
		for i := 0; ; i++ {
			_ = i * i
		}
	case "mem":
		var keep [][]byte
		for range 64 {
			keep = append(keep, make([]byte, 16<<20))
			for j := range keep[len(keep)-1] {
				keep[len(keep)-1][j] = 1
			}
			time.Sleep(20 * time.Millisecond)
		}
		_ = keep
		return
	}
	file := os.Getenv("SANDBOX_FILE")
	parent, _ := strconv.Atoi(os.Getenv("SANDBOX_PID"))
	dial := func(network, addr string) error {
		c, err := net.Dial(network, addr)
		if err != nil {
			return err
		}
		_, err = c.Write([]byte("x"))
		return errors.Join(err, c.Close())
	}
	_, read := os.ReadFile(file)
	_, stat := os.Stat(file)
	_, args := unix.SysctlRaw("kern.procargs2", parent)
	done := map[string]bool{}
	for name, err := range map[string]error{"read": read, "stat": stat, "arguments of the parent": args,
		"write":  os.WriteFile(file+".new", nil, 0o600),
		"tcp":    dial("tcp", os.Getenv("SANDBOX_TCP")),
		"udp":    dial("udp", os.Getenv("SANDBOX_TCP")),
		"unix":   dial("unix", filepath.Join(filepath.Dir(file), "s")),
		"signal": unix.Kill(parent, 0),
		"exec":   exec.Command("/usr/bin/true").Run(),
	} {
		done[name] = err == nil
	}
	if err := unix.Kill(os.Getpid(), 0); err != nil {
		panic(err) // the Go runtime signals itself
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"level": level, "done": done})
}

func runProbe(t *testing.T, mode string) ([]byte, error) {
	t.Helper()
	dir, err := os.MkdirTemp("", "sb") // short: the path of a Unix socket is limited
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := os.WriteFile(filepath.Join(dir, "data"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	local, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = local.Close() }()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pr.Close() }()
	cmd, _, err := Start(func(bool) *exec.Cmd {
		c := exec.Command(os.Args[0])
		c.Env = []string{"SANDBOX_PROBE=" + mode, "SANDBOX_FILE=" + filepath.Join(dir, "data"),
			"SANDBOX_TCP=" + tcp.Addr().String(), "SANDBOX_PID=" + strconv.Itoa(os.Getpid())}
		c.Stdout = pw
		return c
	})
	_ = pw.Close()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 4096)
	n, _ := pr.Read(out)
	return out[:n], cmd.Wait()
}

// TestWorkerIsolation: without the sandbox the probe can do everything it tries, with it nothing (IE-3).
func TestWorkerIsolation(t *testing.T) {
	for mode, level := range map[string]string{"open": "none", "check": "seatbelt, limits"} {
		out, err := runProbe(t, mode)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		var res struct {
			Level string
			Done  map[string]bool
		}
		if err := json.Unmarshal(out, &res); err != nil || res.Level != level || len(res.Done) != 9 {
			t.Fatalf("%s: %s %v", mode, out, err)
		}
		for name, done := range res.Done {
			if done != (mode == "open") {
				t.Errorf("%s: %s succeeded: %v", mode, name, done)
			}
		}
	}
	if !(Level{Seatbelt: true}).Full() {
		t.Error("not reported as full")
	}
}

// TestWorkerLimits: CPU time and memory limits stop the worker (IE-6).
func TestWorkerLimits(t *testing.T) {
	var ee *exec.ExitError
	if _, err := runProbe(t, "cpu"); !errors.As(err, &ee) || !ee.Sys().(syscall.WaitStatus).Signaled() {
		t.Errorf("cpu: %v", err)
	}
	if raceEnabled {
		return // no memory limit under the race detector
	}
	if _, err := runProbe(t, "mem"); !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Errorf("memory: %v", err)
	}
}

// TestWorkerDiesWithParent: a worker whose parent is gone ends itself (IE-1).
func TestWorkerDiesWithParent(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	cmd := exec.Command("/bin/sh", "-c", `"$0" & echo started`, os.Args[0]) // the shell ends at once
	cmd.Env = []string{"SANDBOX_PROBE=orphan"}
	cmd.Stdout = w
	err = cmd.Run()
	_ = w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if out, err := io.ReadAll(r); err != nil || string(out) != "started\n" { // the end of the file: the worker is gone
		t.Fatalf("%q %v", out, err)
	}
}
