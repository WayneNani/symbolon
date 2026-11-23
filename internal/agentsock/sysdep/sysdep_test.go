//go:build linux

package sysdep

import (
	"net"
	"os"
	"path/filepath"
	"testing"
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
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	if ok, err := Hardened(); err != nil || !ok {
		t.Fatalf("not hardened: %v", err)
	}
}

type fakeInfo struct{ os.FileInfo }

func (fakeInfo) Sys() any { return nil }
