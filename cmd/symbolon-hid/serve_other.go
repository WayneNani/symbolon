//go:build !linux

package main

import (
	"context"
	"log/slog"

	"github.com/WayneNani/symbolon/internal/ctap"
)

// serve reports ErrUnsupported: the broker exists for the Linux Flatpak only (27 §1).
func serve(context.Context, *slog.Logger) error { return ctap.ErrUnsupported }
