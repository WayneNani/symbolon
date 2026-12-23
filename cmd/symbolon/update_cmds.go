package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/internal/update"
	"github.com/WayneNani/symbolon/internal/version"
)

// cmdVersion prints "symbolon <version>" (the self-test of `update apply` expects exactly this).
func cmdVersion(_ context.Context, e *env, args []string) error {
	if len(args) != 0 {
		return usageErr("version takes no arguments")
	}
	fmt.Fprintln(e.stdout, "symbolon "+version.Version)
	return nil
}

// cmdUpdate: `update check` reports whether a newer, verified release exists; `update apply` installs it after
// asking (spec/16 §6). Mirrors: SYMBOLON_UPDATE_URL (metadata) and SYMBOLON_UPDATE_TARGETS_URL (release files).
func cmdUpdate(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr("update check | apply [--yes]")
	}
	switch args[0] {
	case "check":
		if err := noArgs(flags(e, "update check", ""), args[1:]); err != nil {
			return err
		}
		_, _, err := updateCheck(ctx, e)
		return err
	case "apply":
		fs := flags(e, "update apply", "[--yes]")
		yes := fs.Bool("yes", false, "install without asking")
		if err := noArgs(fs, args[1:]); err != nil {
			return err
		}
		return updateApply(ctx, e, *yes)
	}
	return usageErr("unknown update command %q", args[0])
}

// noArgs parses flags and refuses positional arguments.
func noArgs(fs *flag.FlagSet, args []string) error {
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("no arguments expected")
	}
	return nil
}

// updateConfig returns the configuration of the updater: the state below the data directory's sibling
// $XDG_STATE_HOME/symbolon/update (else ~/.local/state/symbolon/update), the asset of this platform.
func updateConfig(e *env) (update.Config, error) {
	if e.updates != nil {
		return *e.updates, nil
	}
	state := e.getenv("XDG_STATE_HOME")
	if state == "" {
		h := e.getenv("HOME")
		if h == "" {
			return update.Config{}, cliError("neither XDG_STATE_HOME nor HOME is set")
		}
		state = filepath.Join(h, ".local", "state")
	}
	return update.Config{MetadataURL: e.getenv("SYMBOLON_UPDATE_URL"), TargetsURL: e.getenv("SYMBOLON_UPDATE_TARGETS_URL"),
		StateDir: filepath.Join(state, "symbolon", "update"), Asset: "symbolon_" + runtime.GOOS + "_" + runtime.GOARCH,
		Program: "symbolon", Current: version.Version, Getenv: e.getenv, Now: e.now,
		// The native-messaging host of the browser extension, if it is installed next to the CLI (spec/14).
		Companions: []update.Companion{{Asset: "symbolon-nm_" + runtime.GOOS + "_" + runtime.GOARCH,
			Program: "symbolon-nm", Path: "symbolon-nm"}}}, nil
}

func updateCheck(ctx context.Context, e *env) (*update.Updater, *update.Status, error) {
	cfg, err := updateConfig(e)
	if err != nil {
		return nil, nil, err
	}
	u, err := update.New(cfg)
	if err != nil {
		return nil, nil, err
	}
	st, err := u.Check(ctx)
	if err != nil {
		if msg := u.Overdue(); msg != "" {
			fmt.Fprintln(e.stderr, "warning:", msg)
		}
		return nil, nil, err
	}
	m := st.Metadata
	fmt.Fprintf(e.stdout, "installed: symbolon %s\n", st.Current)
	if st.Latest.String() == "0.0.0" {
		fmt.Fprintln(e.stdout, "newest release: none for this platform")
	} else {
		fmt.Fprintf(e.stdout, "newest release: %s\n", st.Latest)
	}
	fmt.Fprintf(e.stdout, "verified: TUF root %d, timestamp %d, snapshot %d, targets %d; valid until %s\n",
		m[0], m[1], m[2], m[3], st.Expires.UTC().Format(time.RFC3339))
	if st.Stale {
		fmt.Fprintf(e.stderr, "warning: the signed update information expires on %s, so it is more than 45 days "+
			"old although it is renewed every month; the update mirror may be withholding newer releases. If this "+
			"persists, report it (SECURITY.md).\n", st.TargetsExpires.UTC().Format(time.DateOnly))
	}
	switch {
	case st.Available:
		fmt.Fprintln(e.stdout, "an update is available: symbolon update apply")
	case st.Current == version.Dev:
		fmt.Fprintln(e.stdout, "development build: not updated (install a release)")
	default:
		fmt.Fprintln(e.stdout, "up to date")
	}
	return u, st, nil
}

func updateApply(ctx context.Context, e *env, yes bool) error {
	u, st, err := updateCheck(ctx, e)
	if err != nil {
		return err
	}
	if !st.Available {
		return nil
	}
	exe, err := e.exePath()
	if err != nil {
		return err
	}
	if !yes {
		answer, err := e.line(fmt.Sprintf("Install symbolon %s over %s (and symbolon-nm next to it, if installed; the "+
			"current binaries are kept as .previous)? [y/N] ", st.Latest, exe))
		if errors.Is(err, errInput) {
			answer, err = "", nil
		}
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(answer), "y") {
			fmt.Fprintln(e.stdout, "not installed")
			return nil
		}
	}
	if err := u.Apply(ctx, st, exe); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "installed symbolon %s at %s (verified: TUF targets, release signature, SHA256SUMS, self-test)\n",
		st.Latest, exe)
	return nil
}

func (e *env) exePath() (string, error) {
	if e.executable != nil {
		return e.executable()
	}
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}
