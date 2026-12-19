//go:build linux

package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
	"github.com/WayneNani/symbolon/internal/hidbroker"
)

func serve(ctx context.Context, log *slog.Logger) error {
	return hidbroker.Run(ctx, os.Getenv, hidraw.NewScanner(), log)
}
