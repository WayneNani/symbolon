package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/broker/job"
)

// brokerUsage is the synopsis of `symbolon broker` (spec/22 §7, docs/broker.md).
const brokerUsage = "broker run|export --url URL --role ROLE [--audience A] [--ca FILE] [--ssh DIR] " +
	"[--env-file FILE] [-- cmd args]"

// maxBrokerCA bounds the CA file of the broker.
const maxBrokerCA = 1 << 20

// cmdBroker runs the job side of the broker (BR-35…BR-37) inside a CI job: `run` starts a command with the
// credentials in its environment, `export` appends them to $GITHUB_ENV (or --env-file) with masks.
func cmdBroker(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr(brokerUsage)
	}
	switch args[0] {
	case "run":
		return brokerRun(ctx, e, args[1:])
	case "export":
		return brokerExport(ctx, e, args[1:])
	}
	return usageErr(brokerUsage)
}

// brokerFlags are the flags of both subcommands.
type brokerFlags struct {
	url, role, audience, ca, ssh, envFile string
}

func parseBroker(e *env, name string, args []string) (*brokerFlags, []string, error) {
	fs := flags(e, "broker "+name, strings.TrimPrefix(brokerUsage, "broker run|export "))
	f := &brokerFlags{}
	fs.StringVar(&f.url, "url", "", "the broker's https URL")
	fs.StringVar(&f.role, "role", "", "the role of the policy")
	fs.StringVar(&f.audience, "audience", "", "the audience of the ID token (default: the broker URL)")
	fs.StringVar(&f.ca, "ca", "", "PEM file of the broker's CA (default: the system roots)")
	fs.StringVar(&f.ssh, "ssh", "", "directory for an SSH key and certificate (the role must issue one)")
	if name == "export" {
		fs.StringVar(&f.envFile, "env-file", "", "environment file to append to (default: $GITHUB_ENV)")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return nil, nil, err
	}
	if f.url == "" {
		return nil, nil, usageErr(brokerUsage)
	}
	if f.role == "" {
		return nil, nil, usageErr(brokerUsage)
	}
	if f.audience == "" {
		f.audience = f.url
	}
	return f, pos, nil
}

// exchange requests the ID token, exchanges it and writes the SSH files; it returns the environment.
func (f *brokerFlags) exchange(ctx context.Context, e *env) ([]job.Var, error) {
	c := &job.Client{Getenv: e.getenv}
	if f.ca != "" {
		roots, err := brokerRoots(f.ca)
		if err != nil {
			return nil, err
		}
		c.Roots = roots
	}
	var key *crypto.SSHKey
	if f.ssh != "" {
		key = job.NewSSHKey()
	}
	tok, err := c.Token(ctx, f.audience)
	if err != nil {
		return nil, err
	}
	resp, err := c.Exchange(ctx, f.url, tok, f.role, key)
	if err != nil {
		return nil, err
	}
	vars := job.Vars(resp)
	if key != nil {
		if resp.SSH == nil {
			return nil, cliError("the role issued no SSH certificate (drop --ssh)")
		}
		keyPath, certPath, err := job.WriteSSH(f.ssh, key, resp.SSH.Certificate)
		if err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(e.stderr, "symbolon: SSH key %s and certificate %s (serial %d)\n", keyPath, certPath,
			resp.SSH.Serial)
	}
	_, _ = fmt.Fprintf(e.stderr, "symbolon: broker issued %s (%d variables)\n", resp.ID, len(vars))
	return vars, nil
}

func brokerRoots(path string) (*x509.CertPool, error) {
	b, err := readLimited(path, maxBrokerCA)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, cliError("--ca holds no PEM certificate")
	}
	return p, nil
}

// readLimited reads a file of at most limit bytes.
func readLimited(path string, limit int64) ([]byte, error) {
	fi, err := os.Stat(path) //nolint:gosec // G703: a file the user names
	if err != nil {
		return nil, err
	}
	if fi.Size() > limit {
		return nil, cliError(path + " is too large")
	}
	return os.ReadFile(path) //nolint:gosec // G304: a file the user names
}

// brokerRun runs a command with the credentials in its environment (BR-37); the variables override inherited ones.
func brokerRun(ctx context.Context, e *env, args []string) error {
	_, tail, found := splitDash(args)
	f, pos, err := parseBroker(e, "run", args)
	if err != nil {
		return err
	}
	if !found {
		return usageErr(brokerUsage)
	}
	if len(tail) == 0 {
		return usageErr(brokerUsage)
	}
	if len(pos) != len(tail) {
		return usageErr(brokerUsage)
	}
	vars, err := f.exchange(ctx, e)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	var environ []string
	for _, v := range vars {
		set[v.Name] = true
		environ = append(environ, v.Name+"="+v.Value)
	}
	for _, kv := range e.environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !set[name] {
			environ = append(environ, kv)
		}
	}
	code, err := e.exec(ctx, e, tail[0], tail[1:], environ)
	if err != nil {
		return err
	}
	if code != 0 {
		return exitCode(code)
	}
	return nil
}

// brokerExport appends the credentials to the platform's environment file with masks on stdout (BR-37).
func brokerExport(ctx context.Context, e *env, args []string) error {
	f, pos, err := parseBroker(e, "export", args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr(brokerUsage)
	}
	path := f.envFile
	if path == "" {
		path = e.getenv(job.EnvGitHubEnv)
	}
	if path == "" {
		return cliError("no environment file: set --env-file or run inside GitHub or Forgejo Actions ($GITHUB_ENV)")
	}
	vars, err := f.exchange(ctx, e)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // G304: the platform's file
	if err != nil {
		return err
	}
	if err := job.WriteGitHubEnv(out, e.stdout, vars); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
