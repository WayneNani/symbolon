//go:build linux

package sysdep

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPeerCredAndHarden(t *testing.T) {
	dir, err := os.MkdirTemp("", "sd")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	sc, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sc.Close() }()
	f, err := sc.File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	uid, pid, prog, err := PeerCred(int(f.Fd()))
	exe, _ := os.Executable()
	if err != nil || uid != os.Getuid() || pid != os.Getpid() || prog != exe {
		t.Fatalf("%d %d %q %v", uid, pid, prog, err)
	}
	if _, _, _, err := PeerCred(int(os.Stdin.Fd())); err == nil {
		t.Fatal("peer credentials of a non-socket")
	}
	fi, _ := os.Lstat(path)
	if Owner(fi) != os.Getuid() {
		t.Fatal("owner")
	}
	if Owner(fakeInfo{fi}) != -1 {
		t.Fatal("owner without Stat_t")
	}
	if ok, err := Hardened(); err != nil || ok {
		t.Fatalf("hardened before Harden: %v %v", ok, err)
	}
	partlyHardened(t)
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	if ok, err := Hardened(); err != nil || !ok {
		t.Fatalf("not hardened: %v", err)
	}
	// Dumpable again (allowed without privileges): no longer hardened, although RLIMIT_CORE stays 0.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if ok, err := Hardened(); err != nil || ok {
		t.Fatalf("hardened while dumpable: %v %v", ok, err)
	}
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
}

// partlyHardened: a non-dumpable process whose soft or hard RLIMIT_CORE is above 0 is not hardened (a core dump or
// a raised soft limit stays possible). It runs before Harden, as the hard limit cannot be raised again.
func partlyHardened(t *testing.T) {
	t.Helper()
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &r); err != nil {
		t.Fatal(err)
	}
	if r.Max == 0 {
		t.Log("hard RLIMIT_CORE is already 0: partial hardening not checked")
		return
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	for _, lim := range []unix.Rlimit{{Cur: 1, Max: r.Max}, {Cur: 0, Max: r.Max}} {
		if err := unix.Setrlimit(unix.RLIMIT_CORE, &lim); err != nil {
			t.Fatal(err)
		}
		if ok, err := Hardened(); err != nil || ok {
			t.Fatalf("hardened with RLIMIT_CORE %+v: %v %v", lim, ok, err)
		}
	}
}

type fakeInfo struct{ os.FileInfo }

func (fakeInfo) Sys() any { return nil }
