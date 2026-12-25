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
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The tests start this test binary as a probe that applies the sandbox and then tries what a compromised parser
// would try (spec/11 IE-2, IE-3, IE-6).

type probeResult struct {
	Level       string
	Full        bool
	EmptyRoot   bool
	Landlock    int
	Seccomp     bool
	OpenFile    string // "" if the data file could be opened
	CreateFile  string
	DialTCP     string
	DialUnix    string
	DialUDP     string // a datagram to a UDP socket of the parent
	DialPublic  string
	Netlink     string
	Kill        string // signal 0 to the parent
	SelfSignal  string // signal 0 to the worker's own process and thread (the Go runtime needs both)
	ApplyFailed string
	DataLimit   [2]uint64 // RLIMIT_DATA (soft, hard) after Apply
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
	if v, err := strconv.Atoi(os.Getenv("SANDBOX_LANDLOCK_MAX")); err == nil {
		maxLandlockABI = v // stands for an older kernel
	}
	useSeccomp = os.Getenv("SANDBOX_NO_SECCOMP") == ""
	if v, err := strconv.ParseUint(os.Getenv("SANDBOX_DATA_HARD"), 10, 64); err == nil {
		// stands for a parent that started the worker with a lower memory limit than the worker asks for
		_ = unix.Setrlimit(unix.RLIMIT_DATA, &unix.Rlimit{Cur: v, Max: v})
	}
	lv, err := Apply(lim, os.Getenv(EnvNamespaces) == "1")
	res := probeResult{Level: lv.String(), Full: lv.Full(), EmptyRoot: lv.EmptyRoot, Landlock: lv.Landlock,
		Seccomp: lv.Seccomp, ApplyFailed: errText(err)}
	var data unix.Rlimit
	_ = unix.Getrlimit(unix.RLIMIT_DATA, &data)
	res.DataLimit = [2]uint64{data.Cur, data.Max}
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
	res.DialUDP = sendUDP(os.Getenv("SANDBOX_UDP"))
	res.DialPublic = sendUDP("192.0.2.1:53") // TEST-NET-1: never answers; a route is all that is asked
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)
	res.Netlink = errText(err)
	if err == nil {
		_ = unix.Close(fd)
	}
	parent, _ := strconv.Atoi(os.Getenv("SANDBOX_PID"))
	res.Kill = errText(unix.Kill(parent, 0))
	res.SelfSignal = errText(errors.Join(unix.Kill(unix.Getpid(), 0), unix.Tgkill(unix.Getpid(), unix.Gettid(), 0)))
	_ = json.NewEncoder(os.Stdout).Encode(res)
}

// sendUDP sends one datagram and returns the error ("" if it was sent).
func sendUDP(addr string) string {
	p, err := net.Dial("udp", addr)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = p.Close() }()
	_, err = p.Write([]byte("x"))
	return errText(err)
}

// runProbe starts the probe; env holds extra variables (SANDBOX_LANDLOCK_MAX, SANDBOX_NO_SECCOMP).
func runProbe(t *testing.T, mode string, allowNS bool, env ...string) (probeResult, error) {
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
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	var out, errOut strings.Builder
	newCmd := func(ns bool) *exec.Cmd {
		c := exec.Command(os.Args[0], "-test.run=^$")
		flag := "0"
		if ns {
			flag = "1"
		}
		c.Env = []string{"SANDBOX_PROBE=" + mode, EnvNamespaces + "=" + flag, "SANDBOX_FILE=" + file,
			"SANDBOX_TCP=" + ln.Addr().String(), "SANDBOX_UNIX=" + filepath.Join(dir, "s"),
			"SANDBOX_UDP=" + udp.LocalAddr().String(), "SANDBOX_PID=" + strconv.Itoa(os.Getpid())}
		c.Env = append(c.Env, env...)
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

// TestWorkerIsolation: a worker that reports full isolation can neither read the data directory, nor reach the
// network or a TCP, UDP or Unix socket of the parent, nor signal the parent (IE-3); with and without namespaces,
// and with an older Landlock (ABI 4: TCP only, as on Ubuntu 24.04) with and without the seccomp filter.
func TestWorkerIsolation(t *testing.T) {
	cases := []struct {
		name string
		ns   bool
		env  []string
		full bool // the level the worker must report on a kernel with namespaces, Landlock 4 and seccomp
	}{
		{"ns", true, nil, true},
		{"plain", false, nil, true},
		{"ns-ll4", true, []string{"SANDBOX_LANDLOCK_MAX=4"}, true},
		{"ll4", false, []string{"SANDBOX_LANDLOCK_MAX=4"}, true},
		{"ll4-nosc", false, []string{"SANDBOX_LANDLOCK_MAX=4", "SANDBOX_NO_SECCOMP=1"}, false},
		{"none", false, []string{"SANDBOX_LANDLOCK_MAX=0", "SANDBOX_NO_SECCOMP=1"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := runProbe(t, "check", c.ns, c.env...)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s", res.Level)
			if res.ApplyFailed != "" {
				t.Fatal(res.ApplyFailed)
			}
			if res.SelfSignal != "" {
				t.Fatalf("the worker cannot signal itself: %s", res.SelfSignal)
			}
			if res.Full == strings.HasPrefix(res.Level, "reduced") {
				t.Fatalf("level %q, full %v", res.Level, res.Full)
			}
			if !c.full {
				if res.Full {
					t.Fatalf("full isolation reported without namespaces and seccomp under Landlock 4: %+v", res)
				}
				if res.DialUDP != "" || res.Kill != "" {
					t.Fatalf("the probe does not detect what the level reports as open: %+v", res)
				}
				return
			}
			if !res.Full {
				t.Skipf("kernel offers neither namespaces nor Landlock 4 and seccomp: %s", res.Level)
			}
			for name, e := range map[string]string{"open": res.OpenFile, "create": res.CreateFile, "tcp": res.DialTCP,
				"unix": res.DialUnix, "udp": res.DialUDP, "public udp": res.DialPublic, "netlink": res.Netlink,
				"kill": res.Kill} {
				if e == "" {
					t.Errorf("%s succeeded inside the sandbox (%s)", name, res.Level)
				}
			}
		})
	}
}

// TestStartNotDumpable: a non-dumpable parent (09 SA-21) still starts the worker in namespaces and is non-dumpable
// again afterwards; a dumpable parent stays dumpable.
func TestStartNotDumpable(t *testing.T) {
	newCmd := func(bool) *exec.Cmd { return exec.Command(os.Args[0], "-test.run=^$") }
	dumpable := func() int {
		v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	start := func() bool {
		cmd, ns, err := Start(newCmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		return ns
	}
	if !start() {
		t.Skip("the kernel refuses unprivileged user namespaces")
	}
	if dumpable() != 1 {
		t.Fatal("a dumpable test process is no longer dumpable after Start")
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) }()
	if !start() {
		t.Fatal("a non-dumpable parent starts the worker without namespaces")
	}
	if dumpable() != 0 {
		t.Fatal("the parent is dumpable after Start")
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

// TestWorkerInheritedLimit: a worker started with a lower hard memory limit than it asks for keeps that limit and is
// confined as usual (it cannot raise a hard limit; failing there would stop every import under a tighter parent).
func TestWorkerInheritedLimit(t *testing.T) {
	if raceEnabled {
		t.Skip("no memory limit under the race detector")
	}
	for _, c := range []struct {
		name  string
		hard  uint64
		limit uint64
	}{
		{"lower than the worker's", 768 << 20, 768 << 20},
		{"higher than the worker's", 1536 << 20, 1 << 30}, // the probe asks for 1 GiB
	} {
		res, err := runProbe(t, "check", false, "SANDBOX_DATA_HARD="+strconv.FormatUint(c.hard, 10))
		if err != nil {
			t.Fatal(err)
		}
		if res.ApplyFailed != "" {
			t.Fatalf("%s: %s", c.name, res.ApplyFailed)
		}
		if res.DataLimit != [2]uint64{c.limit, c.limit} {
			t.Fatalf("%s: RLIMIT_DATA %v, want %d", c.name, res.DataLimit, c.limit)
		}
	}
}

func TestLevelString(t *testing.T) {
	cases := map[string]Level{
		"reduced (parsing thread only; not isolated: files, network and local sockets, other processes)": {},
		"namespaces, empty root, no capabilities, landlock v6, seccomp, no-new-privs, limits": {Namespaces: true,
			EmptyRoot: true, NoCaps: true, Landlock: 6, Seccomp: true, NoNewPrivs: true, Limits: true, AllThreads: true},
		"seatbelt, limits":                          {Seatbelt: true, Limits: true, AllThreads: true},
		"namespaces, empty root, limits":            {Namespaces: true, EmptyRoot: true, Limits: true, AllThreads: true},
		"landlock v4, seccomp, limits":              {Landlock: 4, Seccomp: true, Limits: true, AllThreads: true},
		"landlock v9, landlock sockets, limits":     {Landlock: 9, LandlockSockets: true, Limits: true, AllThreads: true},
		"landlock v1, seccomp, limits":              {Landlock: 1, Seccomp: true, Limits: true, AllThreads: true},
		"namespaces, landlock v4, seccomp, limits":  {Namespaces: true, Landlock: 4, Seccomp: true, Limits: true, AllThreads: true},
		"namespaces, landlock v9, landlock sockets": {Namespaces: true, Landlock: 9, LandlockSockets: true, AllThreads: true},
		"reduced (landlock v4, limits; not isolated: network and local sockets, other processes)": {Landlock: 4,
			Limits: true, AllThreads: true},
		"reduced (landlock v6, limits; not isolated: network and local sockets)": {Landlock: 6, Limits: true,
			AllThreads: true},
		"reduced (landlock v5, landlock sockets, limits; not isolated: other processes)": {Landlock: 5,
			LandlockSockets: true, Limits: true, AllThreads: true},
		"reduced (namespaces, landlock v4; not isolated: network and local sockets)": {Namespaces: true, Landlock: 4,
			AllThreads: true},
		"reduced (seccomp, limits; not isolated: files)": {Seccomp: true, Limits: true, AllThreads: true},
		"reduced (empty root; not isolated: files, network and local sockets, other processes)": {EmptyRoot: true,
			AllThreads: true},
	}
	for want, l := range cases {
		if got := l.String(); got != want {
			t.Errorf("%+v: %q, want %q", l, got, want)
		}
	}
}

// TestSeccompLevel: the filter counts only without an error; a filter on the calling thread only takes the
// every-thread coverage away, a missing filter does not (the level reports it as no seccomp), and no outcome of the
// filter restores a coverage the earlier steps did not reach.
func TestSeccompLevel(t *testing.T) {
	refused := errors.New("refused")
	cases := []struct {
		name               string
		before, all        bool
		err                error
		seccomp, allThread bool
	}{
		{"every thread", true, true, nil, true, true},
		{"calling thread only", true, false, nil, true, false},
		{"refused", true, false, refused, false, true},
		{"earlier steps on one thread", false, true, nil, true, false},
		{"refused after earlier steps on one thread", false, false, refused, false, false},
	}
	for _, c := range cases {
		sc, all := seccompLevel(c.before, c.all, c.err)
		if sc != c.seccomp || all != c.allThread {
			t.Errorf("%s: seccomp %v, every thread %v; want %v, %v", c.name, sc, all, c.seccomp, c.allThread)
		}
	}
}
