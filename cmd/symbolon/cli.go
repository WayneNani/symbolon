package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/attestation"
	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus"
	"github.com/WayneNani/symbolon/internal/pwned"
	"github.com/WayneNani/symbolon/internal/tpm2"
	"github.com/WayneNani/symbolon/internal/update"
)

// env is everything a command touches outside its arguments, so that tests run commands in-process.
type env struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration) error
	net    Connector
	// names names accounts in an error message (device.personNames); nil before a device is open.
	names func([]logs.ID) string
	// asks: the command runs a removal or key change that the user started, which may ask about a damaged chain of item
	// changes (device.confirmBroken); it holds the names of the vaults. nil: nothing is asked.
	asks map[logs.ID]string
	// hidden reads one line without echo when stdin is a terminal (codes, passwords); otherwise it reads a line.
	hidden func(e *env, prompt string) (string, error)
	// exec runs a child process with the given environment and the CLI's stdio and returns its exit code.
	exec func(ctx context.Context, e *env, name string, args, environ []string) (int, error)
	// environ is the CLI's own environment (inherited by `run` children).
	environ func() []string
	// store opens a directory of the data directory as a store; nil means sync.FileStore. Tests wrap it to inject
	// storage failures.
	store func(dir string) sync.Store
	// entries wraps every read of a vault's items (device.entries); nil reads them directly. Tests wrap it to fail a
	// read or to return plaintexts outside the schema (IT-13, items of a newer client): the test server cannot
	// produce either for a vault the command has just synced.
	entries func(read func() ([]entry, error)) ([]entry, error)
	// pwned is the client of the breach check (spec/10 §5); tests use a fake range service.
	pwned health.Fetcher
	in    *bufio.Reader
	// updates configures `symbolon update` (nil: updateConfig's defaults); tests point it at a local mirror.
	updates *update.Config
	// executable returns the resolved path of the running binary (nil: os.Executable, filepath.EvalSymlinks).
	executable func() (string, error)
	// fido opens the connected FIDO2 security keys (nil: hidraw.System); tests use software authenticators.
	fido ctap.Opener
	// attested returns the list of manufacturers whose security keys count as confirmed (05 SK-4a).
	attested func() *attestation.List
	// oidc configures the IdP login (spec/24 IP-5…IP-8; nil: the system browser and the default HTTP client);
	// tests use a fake provider.
	oidc *idpflow.Config
	// scim is the HTTP client of directory suggestions (spec/24 DS-3; nil: the default); tests trust a fake service.
	scim *http.Client
	// secrets connects to the Secret Service on the session bus (--key-store secret-service, OI-38); tests use a
	// fake service.
	secrets func() (keystore.SecretAPI, error)
	// tpm opens the TPM of --key-store tpm2 (07 KS-17; nil: /dev/tpmrm0); tests use swtpm.
	tpm func() (tpm2.Transport, func() error, error)
	// holds are the locks on data directories that the command holds, lost the error that made it lose one (lock.go).
	holds []*hold
	lost  error
}

func systemEnv() *env {
	return &env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv, now: time.Now,
		sleep: sleepCtx, net: defaultConnector(), hidden: hiddenTerminal, exec: execChild, environ: os.Environ,
		pwned: pwned.New(nil, nil), fido: hidraw.System, attested: attestation.Embedded,
		secrets: sessionSecrets}
}

// sessionSecrets connects to the Secret Service on the session bus (keystore.ErrUnavailable without one).
func sessionSecrets() (keystore.SecretAPI, error) {
	s, err := secretbus.NewSecretService()
	if err != nil {
		return nil, err
	}
	return s, nil
}

// sleepCtx waits for d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// reader returns the buffered stdin reader shared by all line reads of one command.
func (e *env) reader() *bufio.Reader {
	if e.in == nil {
		e.in = bufio.NewReader(e.stdin)
	}
	return e.in
}

// line prints a prompt to stderr and reads one line from stdin (echoed).
func (e *env) line(prompt string) (string, error) {
	var s string
	err := e.unlocked(func() (err error) {
		fmt.Fprint(e.stderr, text.Display(prompt))
		s, err = readLine(e.reader())
		return err
	})
	return s, err
}

// secret prints a prompt to stderr and reads one line without echo when stdin is a terminal.
func (e *env) secret(prompt string) (string, error) {
	var s string
	err := e.unlocked(func() (err error) {
		s, err = e.hidden(e, prompt)
		return err
	})
	return s, err
}

func readLine(r *bufio.Reader) (string, error) {
	s, err := r.ReadString('\n')
	if errors.Is(err, io.EOF) {
		if s == "" {
			return "", errInput
		}
		err = nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// hiddenTerminal reads without echo from a terminal (golang.org/x/term) and falls back to a plain line read for
// pipes and files (scripts, tests).
func hiddenTerminal(e *env, prompt string) (string, error) {
	fmt.Fprint(e.stderr, text.Display(prompt))
	f, ok := e.stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return readLine(e.reader())
	}
	b, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(e.stderr)
	return string(b), err
}

// execChild runs a child process with exactly the given environment and the CLI's stdio.
func execChild(ctx context.Context, e *env, name string, args, environ []string) (int, error) {
	cmd := exec.Command(name, args...) //nolint:gosec // G204: running the user's command is the purpose of `run`
	cmd.Env = environ
	cmd.Stdin, cmd.Stdout, cmd.Stderr = e.stdin, e.stdout, e.stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return 127, err
	}
	return 0, nil
}

// command is one top-level command. The help lists every command that is not hidden.
type command struct {
	name   string
	run    func(ctx context.Context, e *env, args []string) error
	brief  string
	hidden bool
}

// commands returns the commands in the order of the help.
func commands() []command {
	return []command{
		{name: "init", run: cmdInit, brief: "create a new account on this device"},
		{name: "pair", run: cmdPair, brief: "pair this device with an existing one (run --accept on the existing device first)"},
		{name: "confirm", run: cmdConfirm, brief: "head confirmation of a device that joined by recovery (--accept, --history)"},
		{name: "recover", run: cmdRecover, brief: "join this device with a recovery code"},
		{name: "unlock", run: cmdUnlock, brief: "unlock --key: join this device with a FIDO2 security key (passkey with PRF)"},
		{name: "passkey", run: cmdPasskey, brief: passkeyUsage + ": passkeys on FIDO2 security keys (spec/05 §2.1)"},
		{name: "devices", run: cmdDevices, brief: "devices list|rename|rm|revoke: the account's authorities; rename <id> <name> names one, rm <id> removes one and rotates, revoke <id> ends an unknown sign-in at the server"},
		{name: "recovery-codes", run: cmdRecoveryCodes, brief: "recovery-codes new: a new set of recovery codes replaces the active one"},
		{name: "status", run: cmdStatus, brief: "sync and show the state of this device"},
		{name: "fork", run: cmdFork, brief: "fork [show | accept | resolve | export]: compare, accept or resolve a forked account log"},
		{name: "reupload", run: cmdReupload, brief: reuploadUsage},
		{name: "transparency", run: cmdTransparency, brief: transparencyUsage + ": the transparency log of account logs (spec/20)"},
		{name: "emergency", run: cmdEmergency, brief: "emergency setup|status|revoke|veto|request|approve|combine: k-of-n emergency access"},
		{name: "account", run: cmdAccount, brief: "account export|delete: export everything, delete the account (GDPR)"},
		{name: "item", run: cmdItem, brief: itemUsage},
		{name: "trash", run: cmdTrash, brief: "trash list|restore|purge: items moved to the trash (kept 30 days)"},
		{name: "totp", run: cmdTOTP, brief: "print the current TOTP code of an item"},
		{name: "health", run: cmdHealth, brief: "health [--no-network] [--json]: weak, reused, exposed and old passwords; hibp on|off"},
		{name: "import", run: cmdImport, brief: "import <file>: KeePass, 1Password, Bitwarden, CSV, CXF, PuTTY (sandboxed parser)"},
		{name: "export", run: cmdExport, brief: "export --format cxf|csv --out FILE: plaintext export for other managers"},
		{name: "vault", run: cmdVault, brief: "vault create [--shared] [--org O] <name> | list | audit | accept | grant | request | requests | approve | deny | release | rekey | fork"},
		{name: "contact", run: cmdContact, brief: contactUsage},
		{name: "share", run: cmdShare, brief: "share <vault> --with <contact | org/group> [--role read|write|admin]"},
		{name: "unshare", run: cmdUnshare, brief: "unshare <vault> --with <contact | org/group>: remove and rotate the vault key"},
		{name: "org", run: cmdOrg, brief: "org create|invite|join|admit|members|remove|role|propose|proposals|approve|withdraw|policy|invitations|access|" +
			"reconcile|offboard|release|fork|idp|directory (families and teams)"},
		{name: "group", run: cmdGroup, brief: "group set <org> <group> <member>...: the members of a group of an org"},
		{name: "breakglass", run: cmdBreakGlass, brief: "breakglass setup|request|status|veto: pre-authorised emergency access to an org vault"},
		{name: "share-link", run: cmdShareLink, brief: "share-link create|list|revoke: links for people outside the instance"},
		{name: "request-link", run: cmdRequestLink, brief: requestLinkUsage + ": people outside the instance send you a secret"},
		{name: "run", run: cmdRun, brief: "run --env <vault> -- cmd: run a command with the vault's secrets as environment"},
		{name: "read", run: cmdRead, brief: "read symbolon://<vault>/<item>[/<field>]: print one secret"},
		{name: "inject", run: cmdInject, brief: "inject -i template -o file: fill symbolon:// references into a file (0600)"},
		{name: "machine", run: cmdMachine, brief: "machine init|approve|accept|status"},
		{name: "broker", run: cmdBroker, brief: "broker run|export --url URL --role R: credentials from symbolon-broker in a CI job"},
		{name: "agent", run: cmdAgent, brief: agentUsage + ": AI agents ask for single secrets (docs/agents.md)"},
		{name: "ssh-key", run: cmdSSHKey, brief: sshKeyUsage + ": SSH keys in the vault (docs/cli.md)"},
		{name: "ssh-agent", run: cmdSSHAgent, brief: "ssh-agent [--socket P] [--timeout D]: the read-only SSH agent (foreground)"},
		{name: "ssh", run: cmdSSH, brief: "ssh git-setup <item> [--repo]: sign Git commits with a vault key through the agent"},
		{name: "update", run: cmdUpdate, brief: "update check | apply [--yes]: verified updates of this binary (spec/16)"},
		{name: "version", run: cmdVersion, brief: "print the version"},
		// the sandboxed parser that 'import' starts (spec/11 IE-1)
		{name: "import-worker", run: cmdImportWorker, brief: "internal: the sandboxed parser of 'import'", hidden: true},
	}
}

// run executes one command line and returns the process exit code.
func run(ctx context.Context, args []string, e *env) int {
	cmds := commands()
	if len(args) == 0 {
		usage(e.stderr, cmds)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		usage(e.stdout, cmds)
		return 0
	case "--version":
		args = []string{"version"}
	}
	i := slices.IndexFunc(cmds, func(c command) bool { return c.name == args[0] })
	if i < 0 {
		fmt.Fprintf(e.stderr, "symbolon: unknown command %q\n", args[0])
		usage(e.stderr, cmds)
		return 2
	}
	err := cmds[i].run(ctx, e, args[1:])
	e.unlock()
	if e.lost != nil { // a question whose answer no longer counts reads as "no"; this is the reason
		err = e.lost
	}
	if err == nil {
		return 0
	}
	var x exitCode
	if errors.As(err, &x) {
		return int(x)
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	msg := describe(err)
	if e.names != nil {
		msg = explainWith(err, e.names)
	}
	fmt.Fprintf(e.stderr, "symbolon: %s\n", text.Display(msg))
	if errors.Is(err, errUsage) {
		return 2
	}
	return 1
}

func usage(w io.Writer, cmds []command) {
	fmt.Fprintln(w, "usage: symbolon <command> [arguments]")
	fmt.Fprintln(w)
	for _, c := range cmds {
		if !c.hidden {
			fmt.Fprintf(w, "  %-14s %s\n", c.name, c.brief)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run 'symbolon <command> -h' for the flags of a command. Guide: docs/cli.md.")
}

// exitCode is the exit status of a child process run by `symbolon run`.
type exitCode int

func (x exitCode) Error() string { return fmt.Sprintf("exit status %d", int(x)) }

// cliError is an error of the CLI itself.
type cliError string

func (e cliError) Error() string { return string(e) }

const (
	errUsage  cliError = "invalid usage"
	errInput  cliError = "no input"
	errExists cliError = "this directory already holds a Symbolon device or machine"
	// errNoPlatform: a device or machine whose platform-secret file is gone.
	errNoPlatform cliError = "the file platform-secret is missing: without it nothing in this directory opens. " +
		"Restore it from a backup; if there is none, remove the directory and set up this device or machine again"
	errNoHome cliError = "no Symbolon device or machine here; run 'symbolon init', 'pair', 'recover' or 'machine init'"
)

// invariant panics if an operation failed that cannot fail with the inputs the CLI prepared itself (a 32-byte key,
// a name checked before, a freshly created device). Such a failure is a bug, not a user error or an attack, and is
// not handled like one.
func invariant(err error) {
	if err != nil {
		panic(fmt.Sprintf("symbolon: internal error: %v", err))
	}
}

// usageErr returns an error that matches errUsage with a message.
func usageErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, a...))
}

// flags returns a flag set for a command whose errors and help go to stderr.
func flags(e *env, name, args string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "usage: symbolon %s %s\n", name, args)
		fs.PrintDefaults()
	}
	return fs
}

// parse parses flags that may appear before, between or after positional arguments and returns the positional
// arguments. Everything after a "--" is positional.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	head, tail, _ := splitDash(args)
	var pos []string
	for {
		if err := fs.Parse(head); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %w", errUsage, err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return append(pos, tail...), nil
		}
		pos = append(pos, rest[0])
		head = rest[1:]
	}
}

// splitDash splits args at the first "--".
func splitDash(args []string) (head, tail []string, found bool) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:], true
		}
	}
	return args, nil, false
}

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }
