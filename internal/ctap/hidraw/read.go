//go:build linux || (darwin && cgo)

package hidraw

import (
	"context"
	"os"
	"time"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// readReport reads one report from r, which must be pollable (a hidraw node, a pipe): ctx ends a waiting read
// through the deadline.
func readReport(ctx context.Context, r *os.File) ([]byte, error) {
	_ = r.SetReadDeadline(time.Time{})
	expired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = r.SetReadDeadline(time.Unix(1, 0))
		close(expired)
	})
	buf := make([]byte, ctap.ReportSize)
	n, err := r.Read(buf)
	if !stop() {
		<-expired // a late deadline would end the next read
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
