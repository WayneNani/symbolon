package flatpak_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/hidbroker"
	"github.com/WayneNani/symbolon/internal/hidbroker/hidbrokertest"
)

// brokerPath is the part of the host for the FIDO device broker (spec/27, OI-280; see the package comment). session
// is the session bus that activates the exported service files, driver the test binary in the app's data
// directory.
func brokerPath(t *testing.T, session, driver string) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	query := func() hidbrokertest.State {
		t.Helper()
		s, err := hidbrokertest.Query(ctx, session)
		must(t, err)
		return s
	}
	if s := query(); !s.Activatable || s.Owned {
		t.Fatalf("broker before the first call: %+v, want an exported service file and no owner", s)
	}

	// The app's call activates the broker: no key in the container, so an empty list.
	called := time.Now()
	callFromApp(ctx, t, driver, brokerEmpty)
	s := query()
	if !s.Owned {
		t.Fatal("the broker does not own its name after the call")
	}
	behindProxy(t, s.OwnerPID)
	if !running(ctx, t, hidbroker.Name) {
		t.Fatal("flatpak ps does not list the broker after the call")
	}
	t.Logf("the app's call activated the broker; it owns its name through its proxy (process %d)", s.OwnerPID)

	// Idle: the broker gives up its name after IdleTimeout and ends.
	released := waitFor(ctx, t, "the broker to give up its name", func() bool { return !query().Owned })
	if d := released.Sub(called); d < hidbroker.IdleTimeout || d > hidbroker.IdleTimeout+30*time.Second {
		t.Fatalf("the broker gave up its name %v after the call, want %v", d.Round(time.Second), hidbroker.IdleTimeout)
	}
	waitFor(ctx, t, "the broker to end", func() bool { return !running(ctx, t, hidbroker.Name) })
	t.Logf("the broker gave up its name %v after the call and ended", released.Sub(called).Round(time.Second))

	// The descriptor path: the stand-in in the broker's sandbox (its data directory, like the app's driver).
	dir := filepath.Join(os.Getenv("HOME"), ".var", "app", hidbroker.Name, "smoke")
	must(t, os.MkdirAll(dir, 0o700))
	fakeBin := filepath.Join(dir, "driver")
	must(t, copyFile(driver, fakeBin, 0o700))
	fake := exec.CommandContext(ctx, "flatpak", "run", "--command="+fakeBin, "--env="+envDriver+"="+driverFake,
		hidbroker.Name, "-test.run=^TestFlatpakSandbox$", "-test.count=1", "-test.timeout=3m")
	stdin, err := fake.StdinPipe()
	must(t, err)
	var out strings.Builder
	fake.Stdout, fake.Stderr = &out, &out
	must(t, fake.Start())
	ended := false
	defer func() {
		if !ended {
			_ = fake.Process.Kill()
			_ = fake.Wait()
			t.Logf("stand-in broker output:\n%s", out.String())
		}
	}()
	waitFor(ctx, t, "the stand-in broker to own the name", func() bool { return query().Owned })
	behindProxy(t, query().OwnerPID)
	callFromApp(ctx, t, driver, brokerPipe)
	must(t, stdin.Close())
	ended = true
	if err := fake.Wait(); err != nil {
		t.Fatalf("stand-in broker: %v\n%s", err, out.String())
	}
	if query().Owned {
		t.Fatal("the name has an owner after the stand-in ended")
	}
	t.Log("the stand-in released its name through its proxy")
}

// callFromApp runs the driver in the app's sandbox, which asks the broker for the security keys and expects want,
// and logs the answer the driver reported.
func callFromApp(ctx context.Context, t *testing.T, driver, want string) {
	t.Helper()
	out, err := exec.CommandContext(ctx, "flatpak", "run", "--command="+driver, "--env="+envDriver+"="+driverBroker,
		"--env="+envBroker+"="+want, appID, "-test.run=^TestFlatpakSandbox$", "-test.count=1",
		"-test.timeout=1m").CombinedOutput()
	if err != nil {
		t.Fatalf("broker call from the app's sandbox (%s): %v\n%s", want, err, out)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if answer, ok := strings.CutPrefix(line, event+"broker "); ok {
			t.Logf("broker call from the app's sandbox (%s): %s", want, answer)
			return
		}
	}
	t.Fatalf("broker call from the app's sandbox (%s): no answer reported\n%s", want, out)
}

// behindProxy fails unless the connection that owns the broker's name belongs to the xdg-dbus-proxy that Flatpak
// started for the broker's sandbox (it carries the sandbox's .flatpak-info, 27 HB-10): the broker owned its name
// through its own proxy.
func behindProxy(t *testing.T, pid uint32) {
	t.Helper()
	proc := filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10))
	comm, err := os.ReadFile(filepath.Join(proc, "comm"))
	if err != nil || strings.TrimSpace(string(comm)) != "xdg-dbus-proxy" {
		t.Fatalf("owner of %s: process %d is %q (%v), want xdg-dbus-proxy", hidbroker.Name, pid, comm, err)
	}
	info, err := os.ReadFile(filepath.Join(proc, "root", ".flatpak-info"))
	if err != nil || flatpakName(string(info)) != hidbroker.Name {
		t.Fatalf("owner of %s: the proxy's .flatpak-info names %q (%v)", hidbroker.Name, flatpakName(string(info)), err)
	}
}

// flatpakName is name= of the [Application] group of a .flatpak-info.
func flatpakName(info string) string {
	group := ""
	s := bufio.NewScanner(strings.NewReader(info))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if strings.HasPrefix(line, "[") {
			group = line
			continue
		}
		if v, ok := strings.CutPrefix(line, "name="); ok && group == "[Application]" {
			return v
		}
	}
	return ""
}

// running reports whether flatpak ps lists an instance of app.
func running(ctx context.Context, t *testing.T, app string) bool {
	t.Helper()
	out, err := exec.CommandContext(ctx, "flatpak", "ps", "--columns=application").Output()
	must(t, err)
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.TrimSpace(line) == app {
			return true
		}
	}
	return false
}

// waitFor polls cond twice a second until it holds and returns the time it held.
func waitFor(ctx context.Context, t *testing.T, what string, cond func() bool) time.Time {
	t.Helper()
	for {
		if cond() {
			return time.Now()
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %s: %v", what, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// callBroker is driverBroker in the app's sandbox: the app's own opener of the broker (hidbroker.Broker: the
// session bus through the app's proxy, ListFIDODevices, OpenFIDODevice per device, hidraw.FromFD on every
// descriptor), as a ceremony starts it (27 HB-4).
func callBroker(t *testing.T) {
	inSandbox(t, appID)
	conns, err := hidbroker.Broker()()
	for _, c := range conns {
		_ = c.Close()
	}
	switch want := os.Getenv(envBroker); want {
	case brokerEmpty:
		// An unreachable or hidden name would be ErrBrokerUnavailable (ServiceUnknown, AccessDenied, no reply).
		if len(conns) != 0 || err != nil {
			t.Fatalf("broker: %d devices, %v; want an empty list", len(conns), err)
		}
	case brokerPipe:
		// The descriptor arrived (fstat ran on it), and the check of 27 HB-3 refused it in the sandbox.
		if len(conns) != 0 || !errors.Is(err, ctap.ErrDevice) || !strings.Contains(err.Error(), "not a character device") {
			t.Fatalf("broker: %d devices, %v; want the pipe refused as not a character device", len(conns), err)
		}
	default:
		t.Fatalf("%s=%q", envBroker, want)
	}
	answer := "an empty list"
	if err != nil {
		answer = err.Error()
	}
	report(t, "broker", answer)
}

// fakeBroker is driverFake in the broker's sandbox: the stand-in serves until the host closes stdin.
func fakeBroker(t *testing.T) {
	inSandbox(t, hidbroker.Name)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	closed := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(closed); cancel() }()
	if err := hidbrokertest.ServeFake(ctx, slog.New(slog.NewTextHandler(os.Stderr, nil))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	default:
		t.Fatal("the host did not end the stand-in broker")
	}
}
