// Package importworker runs the import worker of spec/11 IE-1…IE-6 for both front ends: the CLI (`symbolon import`)
// and the desktop app (internal/vaultapp, OI-103). The parent opens the file, starts the worker from its own binary
// (`<binary> import-worker`, os.Executable) in the sandbox of internal/sandbox and reads the item stream under the
// limits of IE-5 (Run); the worker confines itself before it reads the first byte of the file and parses exactly
// one file (Serve). The parsers are in core/importer.
package importworker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/internal/sandbox"
)

const (
	// EnvWorker marks the worker's environment; a binary runs the worker only with it (IE-1).
	EnvWorker = "SYMBOLON_IMPORT_WORKER"
	// Command is the worker's argument.
	Command = "import-worker"
	// MaxRequest bounds the request on stdin.
	MaxRequest = 1 << 20
	// FileFD and KeyFileFD are the descriptors of the file and the optional key file in the worker.
	FileFD    = 3
	KeyFileFD = 4
	// ConfirmedCPU is the CPU limit after the user confirmed an expensive key derivation (IE-6).
	ConfirmedCPU = 600
)

// Limits are the resource limits of the worker (IE-6).
var Limits = sandbox.Limits{CPUSeconds: 120, Memory: 2 << 30, Files: 64}

// Request is what the parent sends on stdin (strict CBOR, IE-5).
type Request struct {
	V           uint64            `cbor:"v"`
	Format      string            `cbor:"format"`
	Password    []byte            `cbor:"password,omitempty"`
	UsePassword bool              `cbor:"use_password,omitempty"`
	KeyFile     bool              `cbor:"key_file,omitempty"`
	Map         map[string]string `cbor:"map,omitempty"`
	KDF         KDF               `cbor:"kdf"`
	CPU         uint64            `cbor:"cpu"`
	Memory      uint64            `cbor:"memory"`
	Files       uint64            `cbor:"files"`
}

// KDF are the confirmed key derivation limits of a request (IE-7).
type KDF struct {
	ArgonMemory      uint64 `cbor:"argon_memory"`
	ArgonIterations  uint64 `cbor:"argon_iterations"`
	ArgonParallelism uint64 `cbor:"argon_parallelism"`
	AESRounds        uint64 `cbor:"aes_rounds"`
	PBKDF2           uint64 `cbor:"pbkdf2"`
}

// KDFOf returns the request form of limits.
func KDFOf(l importer.KDFLimits) KDF {
	return KDF{ArgonMemory: l.ArgonMemory, ArgonIterations: l.ArgonIterations,
		ArgonParallelism: l.ArgonParallelism, AESRounds: l.AESRounds, PBKDF2: l.PBKDF2}
}

// Limits returns the limits of a request.
func (k KDF) Limits() importer.KDFLimits {
	return importer.KDFLimits{ArgonMemory: k.ArgonMemory, ArgonIterations: k.ArgonIterations,
		ArgonParallelism: k.ArgonParallelism, AESRounds: k.AESRounds, PBKDF2: k.PBKDF2}
}

// NewRequest returns the first request for a format: the default limits of IE-6 and IE-7.
func NewRequest(format string) Request {
	return Request{V: 1, Format: format, KDF: KDFOf(importer.DefaultKDFLimits), CPU: Limits.CPUSeconds,
		Memory: Limits.Memory, Files: Limits.Files}
}

// Allow raises the request's limits to run exactly the key derivation cost the user confirmed (IE-6, IE-7). The
// memory limit grows by at most the hard Argon2 limit, whatever the cost says (the stream reader already refuses a
// cost above it).
func (r *Request) Allow(cost importer.KDF) {
	r.KDF = KDFOf(r.KDF.Limits().Allow(cost))
	r.CPU = ConfirmedCPU
	r.Memory = Limits.Memory + min(cost.Memory, importer.MaxKDFMemory)<<10
}

// ApplyFunc confines the worker and returns the isolation level it reached.
type ApplyFunc func(l sandbox.Limits) (string, error)

// ErrRequest reports a request the worker cannot read.
var ErrRequest = errors.New("invalid import worker request")

// Serve is the worker: it reads the request, confines the process, reads the file (and key file) and writes the
// stream.
func Serve(stdin io.Reader, input, keyFile *os.File, out io.Writer, apply ApplyFunc) error {
	// Without a key file in the request its descriptor may be the one of the Go runtime's poller, which the finalizer of
	// keyFile would close.
	defer runtime.KeepAlive(keyFile)
	raw, err := io.ReadAll(io.LimitReader(stdin, MaxRequest))
	if err != nil {
		return err
	}
	var req Request
	if err := cbor.Unmarshal(raw, &req); err != nil {
		return ErrRequest
	}
	if req.V != 1 {
		return ErrRequest
	}
	level, err := apply(sandbox.Limits{CPUSeconds: req.CPU, Memory: req.Memory, Files: req.Files})
	if err != nil {
		return err
	}
	o := &importer.Options{Password: req.Password, UsePassword: req.UsePassword, Map: req.Map, KDF: req.KDF.Limits()}
	data, err := ReadBounded(input, importer.MaxInput)
	if err == nil {
		if req.KeyFile {
			o.KeyFile, err = ReadBounded(keyFile, importer.MaxKeyFile)
		}
	}
	var res *importer.Result
	if err == nil {
		res, err = importer.Parse(req.Format, data, o)
	}
	return importer.WriteStream(out, level, res, err)
}

// Requested reports whether a binary was started as the worker: exactly the argument Command and the marker. The
// desktop app checks it first thing in main, before any other initialisation.
func Requested(args []string, getenv func(string) string) bool {
	if len(args) != 1 {
		return false
	}
	if args[0] != Command {
		return false
	}
	return getenv(EnvWorker) == "1"
}

// Main runs the worker of a binary for which Requested holds: the sandbox of internal/sandbox, the file on FileFD
// and the key file on KeyFileFD. It returns the exit status (0 only for a complete stream).
func Main(stdin io.Reader, stdout io.Writer, getenv func(string) string) int {
	ns := getenv(sandbox.EnvNamespaces) == "1"
	apply := func(l sandbox.Limits) (string, error) {
		lv, err := sandboxApply(l, ns)
		return lv.String(), err
	}
	in, kf := workerFiles()
	if err := Serve(stdin, in, kf, stdout, apply); err != nil {
		return 1
	}
	return 0
}

// sandboxApply and workerFiles are the sandbox and the inherited descriptors of the worker; tests of Main replace
// them so that the test process is not confined.
var (
	sandboxApply = sandbox.Apply
	workerFiles  = func() (in, keyFile *os.File) {
		return os.NewFile(FileFD, "import"), os.NewFile(KeyFileFD, "key-file")
	}
)

// ReadBounded reads at most limit bytes; a longer input is importer.ErrTooLarge.
func ReadBounded(f *os.File, limit int64) ([]byte, error) {
	if f == nil {
		return nil, importer.ErrFormat
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.Join(importer.ErrFormat, err)
	}
	if int64(len(b)) > limit {
		return nil, importer.ErrTooLarge
	}
	return b, nil
}

// ErrWorker is the error of a worker that did not end with a complete, valid stream and exit status 0: it hit a
// resource limit (CPU time, memory, the timeout), crashed or broke the stream rules (IE-5, IE-6).
var ErrWorker = errors.New("the import worker failed or hit a resource limit (CPU time, memory); nothing was imported")

// Run starts the worker exe on the file, sends the request and reads the stream (IE-1, IE-5). The worker gets an
// environment of exactly the two variables of IE-1, the file as FileFD and the key file (if any) as KeyFileFD; its
// stderr is discarded (it could echo parts of the file), and it is killed after twice its CPU limit.
func Run(ctx context.Context, exe string, in, keyFile *os.File, req *Request, limits importer.StreamLimits,
) (*importer.StreamResult, error) {
	// A request of fixed types always encodes.
	reqBytes, _ := cbor.Marshal(req)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(2*req.CPU)*time.Second) //nolint:gosec // G115: seconds
	defer cancel()
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	newCmd := func(ns bool) *exec.Cmd {
		c := exec.CommandContext(ctx, exe, Command)
		c.Env = []string{EnvWorker + "=1", sandbox.EnvNamespaces + "=" + map[bool]string{true: "1", false: "0"}[ns]}
		c.Stdin = bytes.NewReader(reqBytes)
		c.Stdout = pw
		c.Stderr = io.Discard
		c.ExtraFiles = []*os.File{in}
		if keyFile != nil {
			c.ExtraFiles = append(c.ExtraFiles, keyFile)
		}
		return c
	}
	cmd, _, err := sandbox.Start(newCmd)
	_ = pw.Close()
	if err != nil {
		_ = pr.Close()
		return nil, err
	}
	sr, readErr := importer.ReadStream(pr, limits)
	_ = pr.Close()
	if readErr != nil {
		_ = cmd.Process.Kill()
	}
	return Outcome(sr, readErr, cmd.Wait())
}

// Outcome accepts the stream only if it was complete and valid and the worker exited with status 0.
func Outcome(sr *importer.StreamResult, readErr, waitErr error) (*importer.StreamResult, error) {
	if readErr != nil {
		return nil, ErrWorker
	}
	if waitErr != nil {
		return nil, ErrWorker
	}
	return sr, nil
}

// ErrNotRegular and ErrTooLarge are the refusals of OpenRegular.
var (
	ErrNotRegular = errors.New("not a regular file")
	ErrTooLarge   = errors.New("file too large")
)

// OpenRegular opens a regular file of at most limit bytes (IE-1, IE-8).
func OpenRegular(path string, limit int64) (*os.File, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	invariant(err) // fstat of an open file
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, ErrNotRegular
	}
	if st.Size() > limit {
		_ = f.Close()
		return nil, ErrTooLarge
	}
	return f, nil
}

// Detect reads at most the first importer.DetectSize bytes of the file and returns the detected format (IE-2); the
// parser checks the format again in the worker.
func Detect(f *os.File) string {
	head := make([]byte, importer.DetectSize)
	n, _ := f.ReadAt(head, 0)
	return importer.Detect(head[:n])
}

// invariant panics on an error that cannot happen.
func invariant(err error) {
	if err != nil {
		panic("importworker: internal error: " + err.Error())
	}
}
