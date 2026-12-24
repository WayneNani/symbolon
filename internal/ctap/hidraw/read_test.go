//go:build linux || (darwin && cgo)

package hidraw

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/term"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// TestReadReport: reads return single reports, a context ends a waiting read but not the next one, and a removed
// device is EOF.
func TestReadReport(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := readReport(ctx, r); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting read: %v", err)
	}
	one, two := bytes.Repeat([]byte{1}, ctap.ReportSize), bytes.Repeat([]byte{2}, ctap.ReportSize)
	if _, err := w.Write(append(bytes.Clone(one), two...)); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{one, two} {
		if p, err := readReport(context.Background(), r); err != nil || !bytes.Equal(p, want) {
			t.Fatalf("read %x %v", p, err)
		}
	}
	_ = w.Close()
	if _, err := readReport(context.Background(), r); !errors.Is(err, io.EOF) {
		t.Fatalf("removed device: %v", err)
	}
}

// TestReadReportLateCancel: a context that ends while a report arrives does not end the next read.
func TestReadReportLateCancel(t *testing.T) {
	report := make([]byte, ctap.ReportSize)
	for range 5000 {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(report)
		ctx, cancel := context.WithCancel(context.Background())
		go cancel()
		_, _ = readReport(ctx, r) // may drop the report
		_, _ = w.Write(report)
		if _, err := readReport(context.Background(), r); err != nil {
			t.Fatalf("read after a cancelled one: %v", err)
		}
		_, _ = r.Close(), w.Close()
	}
}

// ttyPrompt asks at the terminal, because go test gives the test no standard input.
type ttyPrompt struct{ tty *os.File }

func (p ttyPrompt) PIN(retries int) ([]byte, error) {
	_, _ = fmt.Fprintf(p.tty, "FIDO2 PIN of the security key (%d attempts left): ", retries)
	pin, err := term.ReadPassword(int(p.tty.Fd()))
	_, _ = p.tty.WriteString("\n")
	return pin, err
}

func (p ttyPrompt) Touch() { _, _ = p.tty.WriteString("Touch the security key.\n") }

// TestPrompt unlocks with a real key: a new credential (it is not stored on the key), the silent probe, and the same
// hmac-secret output twice. It asks for the PIN twice and for three touches, so it runs only on request:
//
//	SYMBOLON_TEST_FIDO=1 go test -count=1 -v -run TestPrompt ./internal/ctap/hidraw
func TestPrompt(t *testing.T) {
	if os.Getenv("SYMBOLON_TEST_FIDO") == "" {
		t.Skip("SYMBOLON_TEST_FIDO is not set")
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tty.Close() }()
	ctx, p := context.Background(), ttyPrompt{tty}
	keys, err := ctap.OpenAll(ctx, System)
	if err != nil {
		t.Fatal(err)
	}
	defer ctap.CloseAll(keys)
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	id, first, err := ctap.CreateLocal(ctx, keys, ctap.DefaultRP, salt, p)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := keys[0].Find(ctx, ctap.DefaultRP, [][]byte{id}); err != nil || !bytes.Equal(got, id) {
		t.Fatalf("silent probe: %x %v", got, err)
	}
	second, err := ctap.EvaluateLocal(ctx, keys, ctap.DefaultRP, id, salt, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 || !bytes.Equal(first, second) {
		t.Fatal("hmac-secret is not stable")
	}
}
