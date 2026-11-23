//go:build linux

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The tests start this test binary as a probe that applies the sandbox and then tries what a compromised parser
// would try (spec/11 IE-2, IE-3, IE-6).

type probeResult struct {
	Level       string
	Full        bool
	EmptyRoot   bool
	Landlock    int
	OpenFile    string // "" if the data file could be opened
	CreateFile  string
	DialTCP     string
	DialUnix    string
	DialPublic  string
	ApplyFailed string
}

func TestMain(m *testing.M) {
	if mode := os.Getenv("SANDBOX_PROBE"); mode != "" {
		probe(mode)
		return
	}
	os.Exit(m.Run())
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func probe(mode string) {
	lim := Limits{CPUSeconds: 2, Memory: 1 << 30, Files: 64}
	if mode == "mem" {
		lim.Memory = 256 << 20
	}
	lv, err := Apply(lim, os.Getenv(EnvNamespaces) == "1")
	res := probeResult{Level: lv.String(), Full: lv.Full(), EmptyRoot: lv.EmptyRoot, Landlock: lv.Landlock,
		ApplyFailed: errText(err)}
	switch mode {
	case "cpu":
		for i := 0; ; i++ {
			_ = i * i
		}
	case "mem":
		var keep [][]byte
		for range 64 {
			keep = append(keep, make([]byte, 64<<20))
			for j := range keep[len(keep)-1] {
				keep[len(keep)-1][j] = 1
			}
		}
		fmt.Println(len(keep))
		os.Exit(0)
	}
	f, err := os.Open(os.Getenv("SANDBOX_FILE"))
	res.OpenFile = errText(err)
	if f != nil {
		_ = f.Close()
	}
	g, err := os.Create(os.Getenv("SANDBOX_FILE") + ".new")
	res.CreateFile = errText(err)
	if g != nil {
		_ = g.Close()
	}
	c, err := net.Dial("tcp", os.Getenv("SANDBOX_TCP"))
	res.DialTCP = errText(err)
	if c != nil {
		_ = c.Close()
	}
	u, err := net.Dial("unix", os.Getenv("SANDBOX_UNIX"))
	res.DialUnix = errText(err)
	if u != nil {
		_ = u.Close()
	}
	p, err := net.Dial("udp", "192.0.2.1:53") // TEST-NET-1: never answers; a route is all that is asked
	res.DialPublic = errText(err)
	if p != nil {
		_, err = p.Write([]byte("x"))
		res.DialPublic = errText(err)
		_ = p.Close()
	}
	_ = json.NewEncoder(os.Stdout).Encode(res)
}

func runProbe(t *testing.T, mode string, allowNS bool) (probeResult, error) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "data")
	if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ul, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ul.Close() }()
	var out, errOut strings.Builder
	newCmd := func(ns bool) *exec.Cmd {
		c := exec.Command(os.Args[0], "-test.run=^$")
		flag := "0"
		if ns {
			flag = "1"
		}
		c.Env = []string{"SANDBOX_PROBE=" + mode, EnvNamespaces + "=" + flag, "SANDBOX_FILE=" + file,
			"SANDBOX_TCP=" + ln.Addr().String(), "SANDBOX_UNIX=" + filepath.Join(dir, "s")}
		c.Stdout = &out
		c.Stderr = &errOut
		return c
	}
	var cmd *exec.Cmd
	if allowNS {
		cmd, _, err = Start(newCmd)
	} else {
		cmd = newCmd(false)
		err = cmd.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	if err != nil {
		t.Logf("probe %s: %v; stderr: %.2000s", mode, err, errOut.String())
	}
	var res probeResult
	if err == nil {
		if jerr := json.Unmarshal([]byte(out.String()), &res); jerr != nil {
			t.Fatalf("probe output %q: %v", out.String(), jerr)
		}
	}
	return res, err
}

// TestWorkerIsolation: the worker can neither read the data directory nor reach the network (IE-3).
func TestWorkerIsolation(t *testing.T) {
	for _, ns := range []bool{true, false} {
		res, err := runProbe(t, "check", ns)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("namespaces allowed %v: %s; unix socket: %q", ns, res.Level, res.DialUnix)
		if res.ApplyFailed != "" {
			t.Fatal(res.ApplyFailed)
		}
		if !res.Full {
			t.Skipf("kernel offers neither namespaces nor Landlock 4: %s", res.Level)
		}
		for name, e := range map[string]string{"open": res.OpenFile, "create": res.CreateFile, "tcp": res.DialTCP} {
			if e == "" {
				t.Fatalf("%s succeeded inside the sandbox (%s)", name, res.Level)
			}
		}
		if res.EmptyRoot {
			if res.DialUnix == "" || res.DialPublic == "" {
				t.Fatalf("unix socket or network reachable with an empty root: %+v", res)
			}
		}
	}
}

// TestWorkerLimits: CPU time and memory limits stop the worker (IE-6).
func TestWorkerLimits(t *testing.T) {
	for _, mode := range []string{"cpu", "mem"} {
		if mode == "mem" {
			if raceEnabled {
				continue // no memory limit under the race detector
			}
		}
		_, err := runProbe(t, mode, true)
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("%s: worker not stopped: %v", mode, err)
		}
		if mode == "cpu" {
			st, _ := ee.Sys().(syscall.WaitStatus)
			if !st.Signaled() {
				t.Fatalf("cpu: %v", err)
			}
		}
	}
}

func TestLevelString(t *testing.T) {
	cases := map[string]Level{
		"reduced (parsing thread only)": {},
		"namespaces, empty root, no capabilities, landlock v6, no-new-privs, limits": {Namespaces: true, EmptyRoot: true,
			NoCaps: true, Landlock: 6, NoNewPrivs: true, Limits: true, AllThreads: true},
		"landlock v4, limits":               {Landlock: 4, Limits: true, AllThreads: true},
		"reduced (landlock v3, limits)":     {Landlock: 3, Limits: true, AllThreads: true},
		"reduced (namespaces, landlock v3)": {Namespaces: true, Landlock: 3, AllThreads: true},
	}
	for want, l := range cases {
		if got := l.String(); got != want {
			t.Errorf("%+v: %q, want %q", l, got, want)
		}
	}
}
