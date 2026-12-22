// Command symbolon-admin runs operator tasks against the Symbolon database as the owner role: migrate, invite,
// status, account disable/enable, delete-account. See internal/admin.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/WayneNani/symbolon/server/internal/admin"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// run returns the exit code: 0 on success, 2 for usage errors, 1 otherwise.
func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	err := admin.Run(context.Background(), args, getenv, stdout)
	switch {
	case errors.Is(err, admin.ErrUsage):
		_, _ = fmt.Fprint(stderr, admin.Usage)
		return 2
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "symbolon-admin:", err)
		return 1
	}
	return 0
}
