package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/WayneNani/symbolon/internal/update"
	"github.com/WayneNani/symbolon/internal/version"
)

// updateDelay lets the app settle before the automatic update check; updateEvery is its interval (spec/16 UP-14).
const (
	updateDelay = 30 * time.Second
	updateEvery = 24 * time.Hour
)

// checkUpdates runs the update flow of internal/update once, after updateDelay: no check in a Flatpak, for a
// development build or with SYMBOLON_UPDATE_CHECK=off; a newer verified release is installed only after "Yes".
func checkUpdates(ctx context.Context, dir string) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(updateDelay):
	}
	cfg := update.Config{MetadataURL: os.Getenv("SYMBOLON_UPDATE_URL"), TargetsURL: os.Getenv("SYMBOLON_UPDATE_TARGETS_URL"),
		StateDir: filepath.Join(dir, "update"), Asset: "symbolon-desktop_" + goruntime.GOOS + "_" + goruntime.GOARCH,
		Program: "symbolon-desktop", Current: version.Version, Companions: nmHosts()}
	err := update.Offer(ctx, cfg, updateEvery, executable, dialogs{ctx})
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: update check:", err)
	}
}

// nmHosts are the places of the browser extension's native-messaging host (spec/14) that are updated with the
// app: next to the app and where scripts/install-native-host.sh looks first (~/.local/bin).
func nmHosts() []update.Companion {
	asset := "symbolon-nm_" + goruntime.GOOS + "_" + goruntime.GOARCH
	out := []update.Companion{{Asset: asset, Program: "symbolon-nm", Path: "symbolon-nm"}}
	if h, err := os.UserHomeDir(); err == nil {
		out = append(out, update.Companion{Asset: asset, Program: "symbolon-nm", Path: filepath.Join(h, ".local", "bin", "symbolon-nm")})
	}
	return out
}

func executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// dialogs shows the update dialogs with the Wails runtime. GTK's message dialog takes the text as a printf format
// (Wails passes it unchanged), so "%" is escaped.
type dialogs struct{ ctx context.Context }

func (d dialogs) show(t runtime.DialogType, title, msg string) string {
	answer, err := runtime.MessageDialog(d.ctx, runtime.MessageDialogOptions{Type: t, Title: title,
		Message: strings.ReplaceAll(msg, "%", "%%")})
	if err != nil {
		return ""
	}
	return answer
}

func (d dialogs) Ask(title, msg string) bool {
	return d.show(runtime.QuestionDialog, title, msg) == "Yes"
}
func (d dialogs) Inform(title, msg string) { d.show(runtime.InfoDialog, title, msg) }
func (d dialogs) Warn(title, msg string)   { d.show(runtime.WarningDialog, title, msg) }
