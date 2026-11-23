package main

import (
	"context"
	"os"
	"testing"
)

// TestMain lets the test binary act as the import worker: `symbolon import` starts os.Executable() (this binary)
// with SYMBOLON_IMPORT_WORKER=1, so the tests run the real worker process with its sandbox.
func TestMain(m *testing.M) {
	if os.Getenv(envWorker) == "1" {
		workerExit(run(context.Background(), os.Args[1:], systemEnv()))
	}
	os.Exit(m.Run())
}

// workerExit ends the worker process. It is not os.Exit inside TestMain, which coverage tools (gobco) wrap to print
// their report on stdout, the worker's stream.
func workerExit(code int) { os.Exit(code) }
