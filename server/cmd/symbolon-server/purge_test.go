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

// TestPurgeExpired: one purge per tick, repeated while full batches come back, also next to a failure; a failure is logged
// and the loop goes on until the context ends.
func TestPurgeExpired(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	tick := make(chan time.Time)
	calls := make(chan struct{})
	down := errors.New("database down")
	results := []struct {
		more bool
		err  error
	}{{true, nil}, {false, nil}, {true, down}, {false, down}, {false, nil}}
	n := 0
	purge := func(context.Context) (bool, error) {
		r := results[n]
		n++
		defer func() { calls <- struct{}{} }()
		return r.more, r.err
	}
	done := make(chan struct{})
	go func() { purgeExpired(ctx, purge, tick, log); close(done) }()
	for _, want := range []int{2, 2, 1} {
		tick <- time.Now()
		for range want {
			<-calls
		}
	}
	cancel()
	<-done
	if n != 5 || strings.Count(logs.String(), "purge failed") != 2 {
		t.Fatalf("calls %d, log %q", n, logs.String())
	}
}
