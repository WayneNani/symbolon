package main

import (
	"context"
	"log/slog"
	"time"
)

// accessLogPurgeInterval is how often the server deletes access records past their retention (spec/05 §15.3 AU-3).
const accessLogPurgeInterval = time.Hour

// purgeAccessLog runs one bounded purge of the access log per tick until ctx ends. A purge that leaves more
// expired records (a full batch) runs again at once, so a backlog after a retention change drains quickly.
func purgeAccessLog(ctx context.Context, purge func(context.Context) (int, error), tick <-chan time.Time, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			for {
				n, err := purge(ctx)
				if err != nil {
					log.WarnContext(ctx, "access-log purge failed", "err", err)
					break
				}
				if n < accessLogBatch {
					break
				}
			}
		}
	}
}

// accessLogBatch is the batch size of app.purge_access_log (migration 00009).
const accessLogBatch = 10000
