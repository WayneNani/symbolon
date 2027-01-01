package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/internal/tpm2"
	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
)

// serve relays a pair to tpm and returns the app's end and what Serve returned.
func serve(t *testing.T, tpm tpm2.Transport) (*Conn, chan error) {
	t.Helper()
	ours, theirs, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := Serve(ours, tpm)
		_ = ours.Close()
		done <- err
	}()
	c, err := NewConn(theirs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, done
}

// TestKeyStoreOverRelay (07 KS-25): everything the key store sends passes, on a real TPM implementation.
func TestKeyStoreOverRelay(t *testing.T) {
	c, done := serve(t, swtpm.Start(t))
	if _, err := tpm2.ReadProperties(c); err != nil {
		t.Fatal(err)
	}
	auth, data := []byte("0123456789abcdef0123456789abcdef"), bytes.Repeat([]byte{7}, 32)
	s, err := tpm2.Seal(c, auth, data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := tpm2.Unseal(c, s, auth); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%x %v", got, err)
	}
	if _, err := tpm2.Unseal(c, s, data); !errors.Is(err, tpm2.ErrAuthFail) {
		t.Fatalf("wrong PIN: %v", err)
	}
	_ = c.Close()
	if err := <-done; err != io.EOF {
		t.Fatalf("Serve: %v", err)
	}
}

// fake answers every command with success and the handle next.
type fake struct {
	sent int
	next uint32
	resp []byte
	err  error
}

func (f *fake) Send([]byte) ([]byte, error) {
	f.sent++
	if f.resp != nil || f.err != nil {
		return f.resp, f.err
	}
	return response(0, f.next), nil
}

func response(rc uint32, handles ...uint32) []byte {
	b := append([]byte{0x80, 1, 0, 0, 0, 0}, be(rc)...)
	for _, h := range handles {
		b = append(b, be(h)...)
	}
	binary.BigEndian.PutUint32(b[2:], uint32(len(b)))
	return b
}

func be(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// command builds a command from its code and the 32-bit words after the header.
func command(cc uint32, words ...uint32) []byte { return response(cc, words...) }

const (
	rhOwner, rhNull, rhLockout, rhPlatform = 0x40000001, 0x40000007, 0x4000000A, 0x4000000C
	key, other                             = 0x80000000, 0x80000001
	startAuthSession, flushContext, unseal = 0x176, 0x165, 0x15E
)

// TestAllowList (07 KS-25): only the commands of the key store, on what this connection created.
func TestAllowList(t *testing.T) {
	primary := tpm2.StorageKeyCommand()
	changed := bytes.Clone(primary)
	changed[len(changed)-1] ^= 1
	platform := bytes.Clone(primary)
	copy(platform[header:], be(rhPlatform))
	long := command(0x17A, 6, 0x100, 1)
	long[5]++
	short := command(0x17A, 6, 0x100, 1)
	short[5]--
	cut := command(0x17A, 6)[:header+3]
	cut[5] = header + 3
	with := func(cc uint32, h uint32, more ...uint32) []byte { return command(cc, append([]uint32{h}, more...)...) }
	for name, c := range map[string]struct {
		cmd []byte
		ok  bool
	}{
		"properties":                 {command(0x17A, 6, 0x100, 1), true},
		"handles":                    {command(0x17A, 1, 0x81000000, 9), false},
		"storage key":                {primary, true},
		"another template":           {changed, false},
		"platform hierarchy":         {platform, false},
		"session":                    {with(startAuthSession, key, rhNull), true},
		"session with a foreign key": {with(startAuthSession, other, rhNull), false},
		"unsalted session":           {with(startAuthSession, rhNull, rhNull), false},
		"bound session":              {with(startAuthSession, key, rhOwner), false},
		"create":                     {with(0x153, key), true},
		"create elsewhere":           {with(0x153, 0x81000001), false},
		"load":                       {with(0x157, key), true},
		"unseal":                     {with(unseal, key), true},
		"unseal a foreign object":    {with(unseal, other), false},
		"policy authValue":           {with(0x16B, key), true},
		"policy command code":        {with(0x16C, key, unseal), true},
		"policy of another session":  {with(0x16C, 0x03000000, unseal), false},
		"flush":                      {with(flushContext, key), true},
		"flush a foreign session":    {with(flushContext, 0x03000001), false},
		"clear":                      {with(0x126, rhLockout), false},
		"clear on a key":             {with(0x126, key), false},
		"lock reset":                 {with(0x139, rhLockout), false},
		"lock parameters":            {with(0x13A, rhLockout), false},
		"hierarchy password":         {with(0x129, rhOwner), false},
		"persist":                    {with(0x120, rhOwner, key), false},
		"change the PIN":             {with(0x150, key, key), false},
		"random numbers":             {command(0x17B, 32), false},
		"size field":                 {long, false},
		"smaller size field":         {short, false},
		"vendor properties":          {command(0x17A, 0x100, 0x100, 1), false},
		"foreign and bound session":  {with(startAuthSession, other, rhOwner), false},
		"no handle":                  {command(unseal), false},
		"cut handle":                 {cut, false},
		"empty":                      {nil, false},
	} {
		tpm := &fake{next: key}
		f := &filter{tpm: tpm, handles: map[uint32]bool{}}
		if _, err := f.Send(primary); err != nil {
			t.Fatal(err)
		}
		_, err := f.Send(c.cmd)
		if (err == nil) != c.ok || (tpm.sent == 2) != c.ok {
			t.Errorf("%s: %v, %d commands reached the TPM", name, err, tpm.sent)
		}
	}
}

// TestTracking: a handle belongs to the connection from the success of the command that created it until its flush.
func TestTracking(t *testing.T) {
	use := command(unseal, key)
	for name, c := range map[string]struct {
		resp []byte
		owns bool
	}{
		"success":    {response(0, key), true},
		"failure":    {response(0x922, key), false},
		"no handle":  {response(0), false},
		"no header":  {[]byte{0x80, 1}, false},
		"other":      {response(0, other), false},
		"with more":  {append(response(0, key), 1, 2, 3), true},
		"cut handle": {response(0, key)[:header+3], false},
	} {
		f := &filter{tpm: &fake{resp: c.resp}, handles: map[uint32]bool{}}
		if _, err := f.Send(tpm2.StorageKeyCommand()); err != nil {
			t.Fatal(err)
		}
		if f.allowed(use) != c.owns {
			t.Errorf("%s: owns %v", name, !c.owns)
		}
	}
	for _, create := range [][]byte{command(0x157, key), command(startAuthSession, key, rhNull)} {
		tpm := &fake{next: other}
		f := &filter{tpm: tpm, handles: map[uint32]bool{key: true}}
		if _, err := f.Send(create); err != nil || !f.allowed(command(unseal, other)) {
			t.Fatalf("%x: %v", create, err)
		}
		if _, err := f.Send(command(unseal, key)); err != nil || len(f.handles) != 2 { // creates nothing
			t.Fatal(err, f.handles)
		}
		if _, err := f.Send(command(flushContext, other)); err != nil || f.allowed(command(unseal, other)) || !f.allowed(use) {
			t.Fatalf("after the flush: %v %v", err, f.handles)
		}
	}
}

// TestOneTimeSessions: the TPM frees the session of a command that succeeded and gives its handle to others, so the connection
// must not flush it any more. A failed command leaves the session.
func TestOneTimeSessions(t *testing.T) {
	const session = 0x02000000
	create := command(0x153, key)
	binary.BigEndian.PutUint16(create, 0x8002) // with sessions
	for rc, kept := range map[uint32]bool{0: false, 0x98e: true} {
		f := &filter{tpm: &fake{resp: response(rc)}, handles: map[uint32]bool{key: true, session: true}}
		if _, err := f.Send(create); err != nil {
			t.Fatal(err)
		}
		if f.allowed(command(flushContext, session)) != kept || !f.allowed(command(flushContext, key)) {
			t.Errorf("response %x leaves %v", rc, f.handles)
		}
	}
}

// bounded keeps the deadline it was given.
type bounded struct {
	net.Conn
	until time.Time
}

func (b *bounded) SetDeadline(at time.Time) error { b.until = at; return nil }

// TestLifetime: the broker ends a relay after Lifetime, whatever the app does.
func TestLifetime(t *testing.T) {
	a, b := net.Pipe()
	_ = b.Close()
	c := &bounded{Conn: a}
	if err := Serve(c, &fake{}); err != io.EOF {
		t.Fatal(err)
	}
	if left := time.Until(c.until); left <= Lifetime-time.Minute || left > Lifetime {
		t.Fatalf("ends in %v", left)
	}
	app, _ := serve(t, &fake{})
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	if app.Close() == nil {
		t.Fatal("closed twice without an error")
	}
}

// TestServeEnds: a refused command, a TPM that fails and an app that is gone end the connection.
func TestServeEnds(t *testing.T) {
	c, done := serve(t, &fake{})
	if _, err := c.Send(command(0x126, rhLockout)); err == nil {
		t.Fatal("answered")
	}
	if err := <-done; err != ErrRefused {
		t.Fatal(err)
	}
	if _, err := c.Send(tpm2.StorageKeyCommand()); err == nil {
		t.Fatal("sent after the end")
	}

	broken := errors.New("TPM gone")
	c, done = serve(t, &fake{err: broken})
	if _, err := c.Send(tpm2.StorageKeyCommand()); err == nil {
		t.Fatal("answered")
	}
	if err := <-done; err != broken {
		t.Fatal(err)
	}

	// The app leaves without reading the answer.
	a, b := net.Pipe()
	done = make(chan error, 1)
	go func() { done <- Serve(a, &fake{}) }()
	if _, err := b.Write(tpm2.StorageKeyCommand()); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	if err := <-done; err == nil || err == io.EOF {
		t.Fatal(err)
	}
}

// fdFlags returns the flags of a descriptor, an error for one that is not open.
func fdFlags(fd uintptr) (int, error) {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(flags), nil
}

// descriptors are the open descriptors of this process.
func descriptors(t *testing.T) int {
	t.Helper()
	open := 0
	for fd := range 256 {
		if _, err := fdFlags(uintptr(fd)); err == nil {
			open++
		}
	}
	return open
}

// TestPairWithoutDescriptors: wherever the process runs out of descriptors, Pair fails and keeps none.
func TestPairWithoutDescriptors(t *testing.T) {
	ours, theirs, err := Pair() // sets up the runtime's poller, which has descriptors of its own
	if err != nil {
		t.Fatal(err)
	}
	if flags, err := fdFlags(theirs.Fd()); err != nil || flags&syscall.FD_CLOEXEC == 0 {
		t.Fatalf("a child process would inherit the descriptor: %v", err)
	}
	_, _ = ours.Close(), theirs.Close()
	if !syscall.ForkLock.TryLock() {
		t.Fatal("no process can start any more")
	}
	syscall.ForkLock.Unlock()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	set := func(n uint64) {
		t.Helper()
		l := old
		l.Cur = n
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &l); err != nil {
			t.Fatal(err)
		}
	}
	defer set(old.Cur)
	before, failures := descriptors(t), 0
	for n := uint64(1); ; n++ {
		set(n)
		ours, theirs, err := Pair()
		set(old.Cur)
		if err == nil {
			_, _ = ours.Close(), theirs.Close()
			break
		}
		failures++
		if ours != nil || theirs != nil {
			t.Fatal("a connection with an error")
		}
		if now := descriptors(t); now != before {
			t.Fatalf("limit %d: %d descriptors, before %d", n, now, before)
		}
	}
	if failures < 3 {
		t.Fatalf("only %d failures", failures)
	}
}

func TestNewConnRefusesFiles(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewConn(f); err == nil {
		t.Fatal("took a file for a socket")
	}
	if f.Close() == nil {
		t.Fatal("the descriptor stays open")
	}
}
