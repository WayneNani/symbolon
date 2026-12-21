package main

import (
	"context"
	"fmt"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Re-upload after a server restore (28 W-B, RU-1…RU-7): 'symbolon reupload' opens the device on the copy of its own
// branch (07 CS-13), appends the entries of its account, org and vault logs that the restored server lost
// (sync.Engine.Reupload: only onto a served log that is a prefix of the copy, nothing the server did not hold
// before) and then syncs as every command does, which validates everything again. The user starts it after the
// operator announced the restore; a rollback alone is also what an attack looks like.

const reuploadUsage = "reupload: after the operator restored the server from a backup, upload this device's newer log entries again"

func cmdReupload(ctx context.Context, e *env, args []string) error {
	pos, err := parse(flags(e, "reupload", ""), args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("reupload")
	}
	x, err := openOwn(ctx, e)
	if err != nil {
		return err
	}
	res, err := x.eng.Reupload(ctx)
	if err != nil {
		return err
	}
	uploaded, failed := 0, 0
	for _, r := range res {
		fmt.Fprintf(e.stdout, "%s: %s\n", logName(r.Log), reuploadOutcome(r))
		uploaded += r.Uploaded
		if r.Err != nil {
			failed++
		}
	}
	if uploaded > 0 {
		if err := x.refresh(ctx); err != nil {
			return fmt.Errorf("the entries were uploaded again, but the sync still stops (a vault whose newer item "+
				"changes or keys only the server held stays stopped, docs/handbuch.md): %w", err)
		}
		if err := x.save(); err != nil {
			return err
		}
	}
	if failed > 0 {
		return cliError(fmt.Sprintf("%d of %d logs could not be re-uploaded (see above)", failed, len(res)))
	}
	fmt.Fprintf(e.stdout, "Done: %d entries uploaded again; this device syncs with the server.\n", uploaded)
	return nil
}

// logName names a log for the user: the own account log, or an org or vault by its short id.
func logName(id logs.LogID) string {
	if id.Kind == logs.KindAccount {
		return "account log"
	}
	return string(id.Kind) + " " + shortID(id.ID)
}

// reuploadOutcome describes the result of one log.
func reuploadOutcome(r sync.Reuploaded) string {
	if r.Err != nil {
		return fmt.Sprintf("not re-uploaded at entry %d: %s (%d entries uploaded before)", r.From, describe(r.Err),
			r.Uploaded)
	}
	if r.Uploaded == 0 {
		return "complete on the server"
	}
	return fmt.Sprintf("%d entries uploaded again from entry %d", r.Uploaded, r.From)
}
