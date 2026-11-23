package main

import (
	"context"
	"errors"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// The memserver side of account deletion, export and audit (05 §15) for the CLI tests.

func (c memConn) DeleteAccount(ctx context.Context, handle string) ([]client.DeletionBlocker, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	bs, err := c.Session.DeleteAccount(ctx, handle)
	var out []client.DeletionBlocker
	for _, b := range bs {
		out = append(out, client.DeletionBlocker{Org: b.Org, ID: b.ID, Members: uint32(b.Members)}) //nolint:gosec // G115: small counts
	}
	if errors.Is(err, memserver.ErrBlocked) {
		return out, client.ErrBlocked
	}
	if err == nil {
		delete(c.w.handles, handle)
		if c.w.onDelete != nil {
			c.w.onDelete()
		}
	}
	return out, err
}

func (c memConn) ExportServerData(ctx context.Context) ([]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.ExportServerData(ctx)
}

func (c memConn) VaultAudit(ctx context.Context, vault logs.ID, limit int) ([]client.AuditRecord, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	recs, _, err := c.Session.VaultAudit(ctx, vault, 0, limit)
	var out []client.AuditRecord
	for _, r := range recs {
		n := r.Number
		out = append(out, client.AuditRecord{Cursor: r.Cursor, At: time.Unix(int64(r.At), 0), Account: r.Account, //nolint:gosec // G115: test clock
			Machine: r.Machine, Kind: r.Kind, Object: r.Object, Number: &n})
	}
	return out, err
}
