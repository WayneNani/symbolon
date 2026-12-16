package releaseflow

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Exec runs commands on this machine. Stdout and Stderr are the terminal (default os.Stdout, os.Stderr).
type Exec struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// Run implements Runner. A captured command's stderr is part of its error.
func (e Exec) Run(ctx context.Context, c Cmd) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.Name, c.Args...) //nolint:gosec // G204: the release steps
	cmd.Dir, cmd.Env = c.Dir, append(os.Environ(), c.Env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	switch {
	case c.Terminal:
		cmd.Stdin, cmd.Stdout, cmd.Stderr = cmpOr[io.Reader](e.Stdin, os.Stdin), cmpOr[io.Writer](e.Stdout, os.Stdout),
			cmpOr[io.Writer](e.Stderr, os.Stderr)
	case c.Log != "":
		log, err := os.OpenFile(c.Log, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		defer log.Close() //nolint:errcheck // the command's error matters
		cmd.Stdout, cmd.Stderr = log, log
	}
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", c.Name, strings.Join(c.Args, " "), err,
			strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}
