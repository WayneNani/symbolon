package importworker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/internal/sandbox"
)

// TestMain lets the test binary act as the worker: Run starts os.Executable() (this binary) with the marker, so the
// tests run the real worker process with its sandbox.
func TestMain(m *testing.M) {
	if Requested(os.Args[1:], os.Getenv) {
		exit(Main(os.Stdin, os.Stdout, os.Getenv))
	}
	os.Exit(m.Run())
}

// exit ends the worker process (not os.Exit inside TestMain, which coverage tools wrap to print on stdout).
func exit(code int) { os.Exit(code) }

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tempFile(t *testing.T, data []byte) *os.File {
	t.Helper()
	p := filepath.Join(t.TempDir(), "in")
	must(t, os.WriteFile(p, data, 0o600))
	f, err := os.Open(p)
	must(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func exe(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	must(t, err)
	return p
}

func TestRunWorker(t *testing.T) {
	f := tempFile(t, []byte("title,username,password\nMail,alice,pw\n"))
	if got := Detect(f); got != importer.FormatCSV {
		t.Fatal(got)
	}
	req := NewRequest(importer.FormatCSV)
	sr, err := Run(context.Background(), exe(t), f, nil, &req, importer.DefaultStreamLimits)
	must(t, err)
	if sr.Err != nil || len(sr.Result.Items) != 1 || sr.Result.Items[0].Plain.Title != "Mail" {
		t.Fatalf("%+v", sr)
	}
	if sr.Isolation == "" {
		t.Fatal("no isolation level")
	}
	// with a key file (the KDBX parser refuses the file, the stream is still complete)
	kf := tempFile(t, []byte("key"))
	req = NewRequest(importer.FormatKDBX)
	req.KeyFile = true
	sr, err = Run(context.Background(), exe(t), f, kf, &req, importer.DefaultStreamLimits)
	must(t, err)
	if !errors.Is(sr.Err, importer.ErrFormat) {
		t.Fatal(sr.Err)
	}
	// a stream above the parent's limits is discarded
	req = NewRequest(importer.FormatCSV)
	if _, err := Run(context.Background(), exe(t), f, nil, &req, importer.StreamLimits{Total: 8}); !errors.Is(err, ErrWorker) {
		t.Fatal(err)
	}
}

func TestRunFailures(t *testing.T) {
	f := tempFile(t, []byte("x"))
	req := NewRequest(importer.FormatCSV)
	if _, err := Run(context.Background(), filepath.Join(t.TempDir(), "gone"), f, nil, &req, importer.DefaultStreamLimits); err == nil {
		t.Fatal("missing binary")
	}
	closed := tempFile(t, []byte("x"))
	_ = closed.Close()
	if _, err := Run(context.Background(), exe(t), closed, nil, &req, importer.DefaultStreamLimits); err == nil {
		t.Fatal("closed file")
	}
	if sr, err := Outcome(&importer.StreamResult{}, nil, errors.New("exit status 1")); sr != nil || !errors.Is(err, ErrWorker) {
		t.Fatal("exit status")
	}
	if sr, err := Outcome(&importer.StreamResult{}, errors.New("bad stream"), nil); sr != nil || !errors.Is(err, ErrWorker) {
		t.Fatal("stream")
	}
}

func TestRequest(t *testing.T) {
	r := NewRequest(importer.FormatKDBX)
	if r.V != 1 || r.CPU != Limits.CPUSeconds || r.Memory != Limits.Memory || r.Files != Limits.Files ||
		r.KDF.Limits() != importer.DefaultKDFLimits {
		t.Fatalf("%+v", r)
	}
	cost := importer.KDF{Kind: "argon2id", Memory: 1 << 20, Iterations: 100, Parallelism: 4}
	r.Allow(cost)
	if r.CPU != ConfirmedCPU || r.Memory != Limits.Memory+1<<30 || r.KDF.Limits() != importer.DefaultKDFLimits.Allow(cost) {
		t.Fatalf("%+v", r)
	}
}

// Allow never raises the worker's memory limit by more than the hard Argon2 limit of IE-7, even for a cost the
// stream reader would refuse (defence in depth: the parent does not trust the worker, IE-5).
func TestRequestAllowCapped(t *testing.T) {
	r := NewRequest(importer.FormatKDBX)
	r.Allow(importer.KDF{Kind: "argon2id", Memory: crypto.MaxArgon2Memory, Iterations: 1, Parallelism: 1})
	if r.Memory != Limits.Memory+2<<30 {
		t.Fatal(r.Memory)
	}
	r.Allow(importer.KDF{Kind: "argon2id", Memory: crypto.MaxArgon2Memory + 1, Iterations: 1, Parallelism: 1})
	if r.Memory != Limits.Memory+2<<30 {
		t.Fatal(r.Memory)
	}
	r.Allow(importer.KDF{Kind: "argon2id", Memory: 1 << 60, Iterations: 1, Parallelism: 1})
	if r.Memory != Limits.Memory+2<<30 {
		t.Fatal("wrapped or unbounded", r.Memory)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestServe(t *testing.T) {
	noApply := func(sandbox.Limits) (string, error) { return "test", nil }
	enc := func(r Request) io.Reader { b, _ := cbor.Marshal(r); return bytes.NewReader(b) }
	var out bytes.Buffer
	if err := Serve(failingReader{}, nil, nil, &out, noApply); err == nil {
		t.Fatal("stdin")
	}
	if err := Serve(bytes.NewReader([]byte{0xff}), nil, nil, &out, noApply); !errors.Is(err, ErrRequest) {
		t.Fatal(err)
	}
	if err := Serve(enc(Request{V: 2}), nil, nil, &out, noApply); !errors.Is(err, ErrRequest) {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := Serve(enc(Request{V: 1}), nil, nil, &out, func(sandbox.Limits) (string, error) { return "", boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	cases := []struct {
		req  Request
		in   *os.File
		kf   *os.File
		want error
	}{
		{Request{V: 1, Format: importer.FormatCSV}, nil, nil, importer.ErrFormat},
		{Request{V: 1, Format: importer.FormatCSV}, tempFile(t, []byte("title\nx\n")), nil, nil},
		{Request{V: 1, Format: importer.FormatKDBX, KeyFile: true}, tempFile(t, []byte("x")), nil, importer.ErrFormat},
		{Request{V: 1, Format: importer.FormatKDBX, KeyFile: true}, tempFile(t, []byte("x")),
			tempFile(t, make([]byte, importer.MaxKeyFile+1)), importer.ErrTooLarge},
	}
	for i, c := range cases {
		var buf bytes.Buffer
		must(t, Serve(enc(c.req), c.in, c.kf, &buf, noApply))
		sr, err := importer.ReadStream(&buf, importer.DefaultStreamLimits)
		must(t, err)
		if !errors.Is(sr.Err, c.want) {
			t.Fatalf("case %d: %v", i, sr.Err)
		}
	}
	dir, err := os.Open(t.TempDir())
	must(t, err)
	defer func() { _ = dir.Close() }()
	if _, err := ReadBounded(dir, 10); !errors.Is(err, importer.ErrFormat) {
		t.Fatal(err)
	}
}

func TestRequested(t *testing.T) {
	on := func(string) string { return "1" }
	off := func(string) string { return "" }
	for _, c := range []struct {
		args []string
		env  func(string) string
		want bool
	}{
		{[]string{Command}, on, true},
		{[]string{Command}, off, false},
		{[]string{"other"}, on, false},
		{[]string{Command, "x"}, on, false},
		{nil, on, false},
	} {
		if got := Requested(c.args, c.env); got != c.want {
			t.Fatal(c.args, got)
		}
	}
}

func TestMainInProcess(t *testing.T) {
	oldApply, oldFiles := sandboxApply, workerFiles
	defer func() { sandboxApply, workerFiles = oldApply, oldFiles }()
	var gotNS bool
	sandboxApply = func(_ sandbox.Limits, ns bool) (sandbox.Level, error) { gotNS = ns; return sandbox.Level{}, nil }
	in := tempFile(t, []byte("title\nx\n"))
	workerFiles = func() (*os.File, *os.File) { return in, nil }
	req, _ := cbor.Marshal(Request{V: 1, Format: importer.FormatCSV, CPU: 1, Files: 8})
	var out bytes.Buffer
	env := func(v string) func(string) string {
		return func(k string) string { return map[string]string{sandbox.EnvNamespaces: v}[k] }
	}
	if code := Main(bytes.NewReader(req), &out, env("1")); code != 0 || !gotNS {
		t.Fatal(code, gotNS)
	}
	if !strings.Contains(out.String(), "isolation") {
		t.Fatal("no stream")
	}
	if code := Main(bytes.NewReader(req), &out, env("0")); code != 0 || gotNS {
		t.Fatal(code, gotNS)
	}
	if code := Main(bytes.NewReader(nil), &out, env("0")); code != 1 {
		t.Fatal(code)
	}
}

func TestOpenRegular(t *testing.T) {
	if _, err := OpenRegular(filepath.Join(t.TempDir(), "gone"), 10); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := OpenRegular(t.TempDir(), 10); !errors.Is(err, ErrNotRegular) {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "f")
	must(t, os.WriteFile(p, make([]byte, 11), 0o600))
	if _, err := OpenRegular(p, 10); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	f, err := OpenRegular(p, 11)
	must(t, err)
	_ = f.Close()
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	invariant(errors.New("x"))
}
