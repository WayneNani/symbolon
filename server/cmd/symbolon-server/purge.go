package main

import (
	"context"
	"log/slog"
	"time"
)

// logPurgeInterval is how often the server deletes log rows past their retention (spec/05 §15.3 AU-3, AU-7).
const logPurgeInterval = time.Hour

// purgeLogs runs one bounded purge of the access and audit logs per tick until ctx ends. A purge that leaves more
// expired records (a full batch) runs again at once, so a backlog after a retention change drains quickly.
func purgeLogs(ctx context.Context, purge func(context.Context) (int, error), tick <-chan time.Time, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			for {
				n, err := purge(ctx)
				if err != nil {
					log.WarnContext(ctx, "log purge failed", "err", err)
					break
				}
				if n < logBatch {
					break
				}
			}
		}
	}
}

// logBatch is the batch size of app.purge_logs.
const logBatch = 10000
