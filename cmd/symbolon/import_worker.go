package main

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/internal/sandbox"
)

// The import worker (spec/11 IE-1…IE-5): `symbolon import-worker` is started by `symbolon import` with the file as
// descriptor 3, an optional key file as descriptor 4, the request on stdin and the item stream on stdout. It
// confines itself before it reads the file and parses exactly one file.

const (
	// envWorker marks the worker's environment; the command refuses to run without it.
	envWorker = "SYMBOLON_IMPORT_WORKER"
	// maxRequest bounds the request on stdin.
	maxRequest = 1 << 20
	workerFD   = 3
	keyFileFD  = 4
)

// workerRequest is what the parent sends on stdin (strict CBOR).
type workerRequest struct {
	V           uint64            `cbor:"v"`
	Format      string            `cbor:"format"`
	Password    []byte            `cbor:"password,omitempty"`
	UsePassword bool              `cbor:"use_password,omitempty"`
	KeyFile     bool              `cbor:"key_file,omitempty"`
	Map         map[string]string `cbor:"map,omitempty"`
	KDF         workerKDF         `cbor:"kdf"`
	CPU         uint64            `cbor:"cpu"`
	Memory      uint64            `cbor:"memory"`
	Files       uint64            `cbor:"files"`
}

type workerKDF struct {
	ArgonMemory      uint64 `cbor:"argon_memory"`
	ArgonIterations  uint64 `cbor:"argon_iterations"`
	ArgonParallelism uint64 `cbor:"argon_parallelism"`
	AESRounds        uint64 `cbor:"aes_rounds"`
	PBKDF2           uint64 `cbor:"pbkdf2"`
}

func kdfOf(l importer.KDFLimits) workerKDF {
	return workerKDF{ArgonMemory: l.ArgonMemory, ArgonIterations: l.ArgonIterations,
		ArgonParallelism: l.ArgonParallelism, AESRounds: l.AESRounds, PBKDF2: l.PBKDF2}
}

func (k workerKDF) limits() importer.KDFLimits {
	return importer.KDFLimits{ArgonMemory: k.ArgonMemory, ArgonIterations: k.ArgonIterations,
		ArgonParallelism: k.ArgonParallelism, AESRounds: k.AESRounds, PBKDF2: k.PBKDF2}
}

// applyFunc confines the worker and returns the isolation level it reached.
type applyFunc func(l sandbox.Limits) (string, error)

// cmdImportWorker is the hidden worker command.
func cmdImportWorker(_ context.Context, e *env, args []string) error {
	if e.getenv(envWorker) != "1" {
		return usageErr("import-worker is started by 'symbolon import'")
	}
	if len(args) > 0 {
		return usageErr("import-worker takes no arguments")
	}
	ns := e.getenv(sandbox.EnvNamespaces) == "1"
	apply := func(l sandbox.Limits) (string, error) {
		lv, err := workerApply(l, ns)
		return lv.String(), err
	}
	in, kf := workerFiles()
	return runWorker(e.stdin, in, kf, e.stdout, apply)
}

// workerApply and workerFiles are the sandbox and the inherited descriptors of the worker; tests replace them to
// run the worker command inside the test process.
var (
	workerApply = sandbox.Apply
	workerFiles = func() (in, keyFile *os.File) {
		return os.NewFile(workerFD, "import"), os.NewFile(keyFileFD, "key-file")
	}
)

// errWorkerRequest reports a request the worker cannot read.
const errWorkerRequest cliError = "invalid import worker request"

// runWorker reads the request, confines the process, reads the file (and key file) and writes the stream.
func runWorker(stdin io.Reader, input, keyFile *os.File, out io.Writer, apply applyFunc) error {
	raw, err := io.ReadAll(io.LimitReader(stdin, maxRequest))
	if err != nil {
		return err
	}
	var req workerRequest
	if err := cbor.Unmarshal(raw, &req); err != nil {
		return errWorkerRequest
	}
	if req.V != 1 {
		return errWorkerRequest
	}
	level, err := apply(sandbox.Limits{CPUSeconds: req.CPU, Memory: req.Memory, Files: req.Files})
	if err != nil {
		return err
	}
	o := &importer.Options{Password: req.Password, UsePassword: req.UsePassword, Map: req.Map, KDF: req.KDF.limits()}
	data, err := readBounded(input, importer.MaxInput)
	if err == nil {
		if req.KeyFile {
			o.KeyFile, err = readBounded(keyFile, importer.MaxKeyFile)
		}
	}
	var res *importer.Result
	if err == nil {
		res, err = importer.Parse(req.Format, data, o)
	}
	return importer.WriteStream(out, level, res, err)
}

// readBounded reads at most limit bytes; a longer input is importer.ErrTooLarge.
func readBounded(f *os.File, limit int64) ([]byte, error) {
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
