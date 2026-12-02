package main

import (
	"context"
	"io"
	"os"

	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/internal/importworker"
	"github.com/WayneNani/symbolon/internal/sandbox"
)

// The import worker (spec/11 IE-1…IE-5): `symbolon import-worker` is started by `symbolon import` with the file as
// descriptor 3, an optional key file as descriptor 4, the request on stdin and the item stream on stdout. It
// confines itself before it reads the file and parses exactly one file. The worker and its start are shared with
// the desktop app (internal/importworker).

// envWorker marks the worker's environment; the command refuses to run without it.
const envWorker = importworker.EnvWorker

// workerRequest is what the parent sends on stdin (strict CBOR).
type workerRequest = importworker.Request

func kdfOf(l importer.KDFLimits) importworker.KDF { return importworker.KDFOf(l) }

// applyFunc confines the worker and returns the isolation level it reached.
type applyFunc = importworker.ApplyFunc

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
		return os.NewFile(importworker.FileFD, "import"), os.NewFile(importworker.KeyFileFD, "key-file")
	}
)

// errWorkerRequest reports a request the worker cannot read.
var errWorkerRequest = importworker.ErrRequest

// runWorker reads the request, confines the process, reads the file (and key file) and writes the stream.
func runWorker(stdin io.Reader, input, keyFile *os.File, out io.Writer, apply applyFunc) error {
	return importworker.Serve(stdin, input, keyFile, out, apply)
}

// readBounded reads at most limit bytes; a longer input is importer.ErrTooLarge.
func readBounded(f *os.File, limit int64) ([]byte, error) { return importworker.ReadBounded(f, limit) }
