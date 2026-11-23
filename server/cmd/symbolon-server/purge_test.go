package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestPurgeAccessLog: one purge per tick, repeated while full batches come back; a failure is logged and the
// loop goes on until the context ends.
func TestPurgeAccessLog(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	tick := make(chan time.Time)
	calls := make(chan struct{})
	results := []int{accessLogBatch, 3, -1, 0}
	n := 0
	purge := func(context.Context) (int, error) {
		r := results[n]
		n++
		defer func() { calls <- struct{}{} }()
		if r < 0 {
			return 0, errors.New("database down")
		}
		return r, nil
	}
	done := make(chan struct{})
	go func() { purgeAccessLog(ctx, purge, tick, log); close(done) }()
	for _, want := range []int{2, 1, 1} { // full batch then 3; failure; 0
		tick <- time.Now()
		for range want {
			<-calls
		}
	}
	cancel()
	<-done
	if n != 4 || strings.Count(logs.String(), "access-log purge failed") != 1 {
		t.Fatalf("calls %d, log %q", n, logs.String())
	}
}
