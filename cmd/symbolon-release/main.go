// Command symbolon-release performs a release from the tip of main to published update metadata (docs/betrieb.md
// "Release"): the owner's review of the changes, ci, tag, draft, scripts/release-verify.sh, the offline signature of
// SHA256SUMS, publish, the TUF targets and a client check. The owner touches the hardware key twice. Run it again
// after a failure; it continues where it stopped. The logic is in internal/releaseflow.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/releaseflow"
	"github.com/WayneNani/symbolon/internal/update"
	"github.com/WayneNani/symbolon/internal/update/trust"
)

func main() {
	// 09 SA-21: tokens of the release tools pass through; the keys stay in symbolon-tuf and ssh-keygen.
	agentsock.HardenOrWarn(os.Stderr, "symbolon-release")
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	home, _ := os.UserHomeDir()
	key := func(role string) string {
		return filepath.Join(home, ".ssh", "id_ed25519_sk_symbolon_"+role+"_yubikey-a")
	}
	fs := flag.NewFlagSet("symbolon-release", flag.ExitOnError)
	releaseKey := fs.String("release-key", key("release"), "key handle of the release key")
	targetsKey := fs.String("targets-key", key("tuf_targets"), "key handle of the TUF targets key")
	podman := fs.String("podman", os.Getenv("PODMAN"), `podman command (e.g. "distrobox-host-exec podman")`)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(os.Stderr, "usage: symbolon-release [flags] vX.Y.Z   (from the repository root)")
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	root, err := os.Getwd()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	in := bufio.NewReader(os.Stdin)
	err = releaseflow.Run(ctx, releaseflow.Config{
		Tag: fs.Arg(0), Root: root, ReleaseKey: *releaseKey, TargetsKey: *targetsKey, Podman: *podman,
		Runner: releaseflow.Exec{}, Out: os.Stdout, LookPath: exec.LookPath,
		Confirm: func(q string) bool {
			fmt.Printf("%s [y/N] ", q)
			a, _ := in.ReadString('\n')
			return strings.EqualFold(strings.TrimSpace(a), "y")
		},
		Ask: func(q string) (string, error) {
			// The approval of the changes comes from the person at the terminal, not from a pipe or a script.
			if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
				return "", errors.New("stdin and stdout must be a terminal")
			}
			fmt.Print(q)
			return in.ReadString('\n')
		},
		Trusted:   trust.Root,
		Published: published,
	})
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "symbolon-release:", releaseflow.Clean(err.Error()))
		return 1
	}
	return 0
}

// published runs the client's check against the published metadata with the shipped root and a fresh state.
func published(ctx context.Context) (tuf.Version, error) {
	dir, err := os.MkdirTemp("", "symbolon-release-check-")
	if err != nil {
		return tuf.Version{}, err
	}
	defer os.RemoveAll(dir) //nolint:errcheck // temporary
	u, err := update.New(update.Config{StateDir: dir, Asset: "symbolon_linux_amd64", Program: "symbolon",
		Current: "0.0.0"})
	if err != nil {
		return tuf.Version{}, err
	}
	st, err := u.Check(ctx)
	if err != nil {
		return tuf.Version{}, err
	}
	return st.Latest, nil
}
