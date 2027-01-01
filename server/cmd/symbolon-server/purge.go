package main

import (
	"context"
	"log/slog"
	"time"
)

// purgeInterval is how often the server deletes what is past its time (store.Purge).
const purgeInterval = time.Hour

// purgeExpired runs one bounded purge per tick until ctx ends. A purge that leaves more (a full batch) runs again at once,
// so a backlog after a retention change drains quickly.
func purgeExpired(ctx context.Context, purge func(context.Context) (bool, error), tick <-chan time.Time, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			for more := true; more; {
				var err error
				if more, err = purge(ctx); err != nil {
					log.WarnContext(ctx, "purge failed", "err", err)
				}
			}
		}
	}
}
