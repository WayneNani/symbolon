package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// refPrefix starts a secret reference (konzept §8.1).
const refPrefix = "symbolon://"

// ref is a parsed reference symbolon://<vault>/<item>[/<field>].
type ref struct{ vault, item, field string }

// parseRef parses a reference. Versions (…@3) are not supported in phase 1.
func parseRef(s string) (ref, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), refPrefix)
	if !ok {
		return ref{}, usageErr("a reference starts with %s", refPrefix)
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ref{}, usageErr("a reference is %s<vault>/<item>[/<field>]", refPrefix)
	}
	r := ref{vault: parts[0], item: parts[1]}
	if len(parts) == 3 {
		r.field = parts[2]
	}
	if strings.Contains(r.item, "@") || strings.Contains(r.field, "@") {
		return ref{}, usageErr("versioned references (@n) are not supported yet")
	}
	return r, nil
}

// source yields the secrets of a vault by name: a device (its own vaults) or a machine (granted vaults, with the
// cache of MS-3).
type source interface {
	secrets(ctx context.Context, vault string) ([]machine.Secret, error)
}

// openSource opens the device or the machine of the data directory.
func openSource(ctx context.Context, e *env) (source, error) {
	h, err := homeDir(e)
	if err != nil {
		return nil, err
	}
	kind, err := h.kind()
	if err != nil {
		return nil, err
	}
	switch kind {
	case "device":
		x, err := openDevice(ctx, e)
		if err != nil {
			return nil, err
		}
		return deviceSource{x}, nil
	case "machine":
		m, err := openMachine(e, h)
		if err != nil {
			return nil, err
		}
		return &machineSource{e: e, m: m}, nil
	}
	return nil, errNoHome
}

type deviceSource struct{ x *device }

func (s deviceSource) secrets(_ context.Context, name string) ([]machine.Secret, error) {
	vault, err := s.x.resolveVault(name)
	if err != nil {
		return nil, err
	}
	es, err := s.x.entries(vault)
	if err != nil {
		return nil, err
	}
	var out []machine.Secret
	for _, en := range es {
		if !listed(en.plain) {
			continue
		}
		if sec, ok := machine.FromPlain(en.id, en.plain); ok {
			out = append(out, sec)
		}
	}
	return out, nil
}

type machineSource struct {
	e *env
	m *machine.Machine
	t sync.Transport
}

func (s *machineSource) secrets(ctx context.Context, name string) ([]machine.Secret, error) {
	if s.t == nil {
		st := s.m.State()
		t, err := s.e.net.DialMachine(ctx, st.Server, st.Trust.Account.Account, s.m.Identity())
		if errors.Is(err, machine.ErrUnreachable) {
			s.t, err = unreachableTransport{err: err}, nil
		} else if err == nil {
			s.t = t
		}
		if err != nil {
			return nil, refused(err)
		}
	}
	r, err := s.m.Secrets(ctx, s.t, name)
	if err != nil {
		return nil, refused(err)
	}
	if r.Offline {
		fmt.Fprintf(s.e.stderr, "symbolon: server unreachable; using secrets cached at %s (valid until %s)\n",
			unix(r.Entry.Fetched), unix(r.Entry.Fetched+r.Entry.TTL))
	}
	return r.Entry.Secrets, nil
}

// refused names what it means for a machine when the server rejects its sign-in or its read of a vault.
func refused(err error) error {
	if errors.Is(err, client.ErrUnauthenticated) {
		return fmt.Errorf("no access: the server refuses the sign-in of this machine (revoked, or unknown to it): %w", err)
	}
	if errors.Is(err, sync.ErrForbidden) {
		return fmt.Errorf("no access: the server refuses this machine the vault (access revoked): %w", err)
	}
	return err
}

func unix(t uint64) string { return time.Unix(int64(t), 0).UTC().Format(time.RFC3339) } //nolint:gosec // G115: clock seconds

// unreachableTransport stands for a server that could not be dialled. The machine's first call (GetLog of the
// trusted account log) fails with the dial error, which matches machine.ErrUnreachable, so the machine falls back
// to its cache (MS-3); it makes no other call after that failure.
type unreachableTransport struct {
	sync.Transport
	err error
}

func (u unreachableTransport) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) {
	return nil, u.err
}

// resolver resolves references against a source, loading each vault once. An SSH private key is resolved only
// after a confirmation or with --allow-private-key (allowKey, S19); one confirmation covers the whole command.
type resolver struct {
	e        *env
	src      source
	vaults   map[string][]machine.Secret
	allowKey bool
}

// checkKey asks before v, the value of secret s about to be handed out, is an SSH private key (S19).
func (r *resolver) checkKey(s machine.Secret, v string) error {
	fields := make([]items.Field, 0, len(s.Fields))
	for _, f := range s.Fields {
		fields = append(fields, items.Field{Kind: f.Kind, Value: f.Value})
	}
	if !privateKeyAmong(fields, v) {
		return nil
	}
	if err := confirmPrivateKey(r.e, r.allowKey, "The secret "+s.Name); err != nil {
		return err
	}
	r.allowKey = true
	return nil
}

func (r *resolver) value(ctx context.Context, rf ref) (string, error) {
	list, ok := r.vaults[rf.vault]
	if !ok {
		var err error
		list, err = r.src.secrets(ctx, rf.vault)
		if err != nil {
			return "", err
		}
		r.vaults[rf.vault] = list
	}
	s, err := pick(list, rf)
	if err != nil {
		return "", err
	}
	v, ok := s.Value()
	missing := "secret " + rf.item + " has no value"
	if rf.field != "" {
		var f machine.Field
		f, ok = s.Field(rf.field)
		v, missing = f.Value, "secret "+rf.item+" has no field "+rf.field
	}
	if !ok {
		return "", cliError(missing)
	}
	if err := r.checkKey(s, v); err != nil {
		return "", err
	}
	return v, nil
}

// idPrefix marks an item reference by id: symbolon://<vault>/id:<hex prefix>.
const idPrefix = "id:"

// minIDPrefix is the shortest item-id prefix a reference may use (8 hex digits, 32 bits).
const minIDPrefix = 8

// pick finds the secret a reference names: by exact name, or with the explicit syntax "id:<prefix>" by an item-id
// prefix of at least minIDPrefix hex digits. More than one match is an error, never the first one found.
func pick(list []machine.Secret, rf ref) (machine.Secret, error) {
	var found []machine.Secret
	if p, byID := strings.CutPrefix(rf.item, idPrefix); byID {
		if len(p) < minIDPrefix {
			return machine.Secret{}, usageErr("an item-id reference needs at least %d hex digits (id:%s)", minIDPrefix, p)
		}
		for _, s := range list {
			if strings.HasPrefix(s.Item.String(), strings.ToLower(p)) {
				found = append(found, s)
			}
		}
	} else {
		for _, s := range list {
			if s.Name == rf.item {
				found = append(found, s)
			}
		}
	}
	switch len(found) {
	case 0:
		return machine.Secret{}, fmt.Errorf("%w: no secret %s in vault %s", sync.ErrNotFound, rf.item, rf.vault)
	case 1:
		return found[0], nil
	default:
		return machine.Secret{}, cliError(fmt.Sprintf("%d secrets in vault %s match %s; use id:<prefix> to choose one",
			len(found), rf.vault, rf.item))
	}
}

// cmdRead prints one secret (explicitly requested output).
func cmdRead(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "read", "[-n] [--"+allowPrivateKeyFlag+"] symbolon://<vault>/<item>[/<field>]")
	noNewline := fs.Bool("n", false, "do not print a trailing newline (e.g. for the Podman shell secret driver)")
	allowKey := fs.Bool(allowPrivateKeyFlag, false, allowPrivateKeyUsage)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("read takes exactly one reference")
	}
	rf, err := parseRef(pos[0])
	if err != nil {
		return err
	}
	src, err := openSource(ctx, e)
	if err != nil {
		return err
	}
	v, err := (&resolver{e: e, src: src, vaults: map[string][]machine.Secret{}, allowKey: *allowKey}).value(ctx, rf)
	if err != nil {
		return err
	}
	if *noNewline {
		_, err = io.WriteString(e.stdout, v)
		return err
	}
	_, err = fmt.Fprintln(e.stdout, v)
	return err
}

// envName is a portable environment variable name.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// riskyEnv are variables through which a value can run code or redirect what the child executes (loader, shell and
// interpreter hooks, search paths). A secret with such a name is not set unless --allow-env names it.
var riskyEnv = map[string]bool{
	"PATH": true, "IFS": true, "BASH_ENV": true, "ENV": true, "PROMPT_COMMAND": true, "SHELLOPTS": true,
	"BASHOPTS": true, "CDPATH": true, "HOME": true, "SHELL": true, "TMPDIR": true, "NODE_OPTIONS": true,
	"NODE_PATH": true, "PYTHONPATH": true, "PYTHONSTARTUP": true, "PYTHONHOME": true, "PYTHONINSPECT": true,
	"PERL5OPT": true, "PERL5LIB": true, "PERLLIB": true, "RUBYOPT": true, "RUBYLIB": true, "JAVA_TOOL_OPTIONS": true,
	"_JAVA_OPTIONS": true, "JDK_JAVA_OPTIONS": true, "CLASSPATH": true, "GCONV_PATH": true, "LOCPATH": true,
	"NLSPATH": true, "HOSTALIASES": true, "RESOLV_HOST_CONF": true, "MALLOC_CHECK_": true, "SSL_CERT_FILE": true,
	"SSL_CERT_DIR": true, "EDITOR": true, "VISUAL": true, "PAGER": true, "GOFLAGS": true, "SYMBOLON_HOME": true,
}

// riskyPrefixes are prefixes of variable families with the same risk.
var riskyPrefixes = []string{"LD_", "DYLD_", "GIT_", "BASH_FUNC_", "PYTHON", "NPM_CONFIG_", "LUA_"}

// risky reports whether a variable name can change what the child runs or loads.
func risky(name string) bool {
	if riskyEnv[strings.ToUpper(name)] {
		return true
	}
	for _, p := range riskyPrefixes {
		if strings.HasPrefix(strings.ToUpper(name), p) {
			return true
		}
	}
	return false
}

// cmdRun runs a command with the secrets of a vault as environment variables of the child only (konzept §8.3):
// each secret whose name is a valid variable name becomes NAME=value; the CLI's own environment is inherited and
// overridden by the secrets (with a warning per overridden variable). Secrets named like loader, shell or
// interpreter hooks (risky) are skipped unless --allow-env names them.
func cmdRun(ctx context.Context, e *env, args []string) error {
	head, tail, found := splitDash(args)
	fs := flags(e, "run", "--env <vault> [--allow-env NAME]... [--"+allowPrivateKeyFlag+"] -- <command> [args]")
	vault := fs.String("env", "", "vault whose secrets become environment variables")
	allowKey := fs.Bool(allowPrivateKeyFlag, false, allowPrivateKeyUsage)
	var allow multi
	fs.Var(&allow, "allow-env", "set a secret even though its name is a loader, shell or interpreter hook (repeatable)")
	pos, err := parse(fs, head)
	if err != nil {
		return err
	}
	if !found || len(tail) == 0 || len(pos) != 0 || *vault == "" {
		return usageErr("run --env <vault> -- <command> [args]")
	}
	src, err := openSource(ctx, e)
	if err != nil {
		return err
	}
	list, err := src.secrets(ctx, *vault)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, a := range allow {
		allowed[a] = true
	}
	r := &resolver{e: e, allowKey: *allowKey}
	set := map[string]string{}
	for _, s := range list {
		if !envName.MatchString(s.Name) {
			fmt.Fprintf(e.stderr, "symbolon: skipping secret %q: not a valid variable name\n", s.Name)
			continue
		}
		if risky(s.Name) && !allowed[s.Name] {
			fmt.Fprintf(e.stderr, "symbolon: skipping secret %q: it could change what the command runs or loads "+
				"(--allow-env %s sets it anyway)\n", s.Name, s.Name)
			continue
		}
		v, ok := s.Value()
		if !ok {
			continue
		}
		if err := r.checkKey(s, v); err != nil {
			return err
		}
		set[s.Name] = v
	}
	var environ []string
	for _, kv := range e.environ() {
		name, _, _ := strings.Cut(kv, "=")
		if _, ok := set[name]; ok {
			fmt.Fprintf(e.stderr, "symbolon: the secret %s overrides the inherited variable of that name\n", name)
			continue
		}
		environ = append(environ, kv)
	}
	for k, v := range set {
		environ = append(environ, k+"="+v)
	}
	e.unlock() // the child may run for as long as it wants, and call symbolon itself
	code, err := e.exec(ctx, e, tail[0], tail[1:], environ)
	if err != nil {
		return err
	}
	if code != 0 {
		return exitCode(code)
	}
	return nil
}

// placeholder matches {{ symbolon://… }} in a template.
var placeholder = regexp.MustCompile(`\{\{\s*(symbolon://[^\s}]+)\s*\}\}`)

// cmdInject fills the references of a template into a file with mode 0600 (konzept §8.3). The output is written to
// a temporary file in the target directory and renamed over the target; a symlink at the target is refused.
func cmdInject(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "inject", "-i <template|-> -o <file|-> [--"+allowPrivateKeyFlag+"]")
	in := fs.String("i", "", "template file ('-' for stdin)")
	out := fs.String("o", "", "output file, written with mode 0600 ('-' for stdout)")
	allowKey := fs.Bool(allowPrivateKeyFlag, false, allowPrivateKeyUsage)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *in == "" || *out == "" || len(pos) != 0 {
		return usageErr("inject -i <template|-> -o <file|->")
	}
	tpl, err := readInput(e, *in)
	if err != nil {
		return err
	}
	if *out != "-" {
		if err := checkTarget(*out); err != nil {
			return err
		}
	}
	src, err := openSource(ctx, e)
	if err != nil {
		return err
	}
	r := &resolver{e: e, src: src, vaults: map[string][]machine.Secret{}, allowKey: *allowKey}
	var failed error
	result := placeholder.ReplaceAllStringFunc(string(tpl), func(m string) string {
		if failed != nil {
			return ""
		}
		rf, err := parseRef(placeholder.FindStringSubmatch(m)[1])
		if err == nil {
			var v string
			v, err = r.value(ctx, rf)
			if err == nil {
				return v
			}
		}
		failed = err
		return ""
	})
	if failed != nil {
		return failed
	}
	if *out == "-" {
		_, err = io.WriteString(e.stdout, result)
		return err
	}
	return writeSecretFile(*out, []byte(result))
}

// maxTemplate bounds a template.
const maxTemplate = 4 << 20

func readInput(e *env, path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(e.reader(), maxTemplate))
	}
	f, err := os.Open(path) //nolint:gosec // G304: the user's template
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxTemplate))
}

// checkTarget refuses a symlink or a non-regular file at the output path.
func checkTarget(path string) error {
	fi, err := os.Lstat(path) //nolint:gosec // G703: the output path is the user's own argument
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return cliError("refusing to write through the symlink " + path)
	}
	if !fi.Mode().IsRegular() {
		return cliError("refusing to overwrite the non-regular file " + path)
	}
	return nil
}

// writeSecretFile writes data to path with mode 0600: a new temporary file in the same directory, synced, then
// renamed over the target (rename replaces a symlink planted after the check instead of following it).
func writeSecretFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".symbolon-inject-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // CreateTemp creates the file with mode 0600
	_, werr := tmp.Write(data)
	serr := tmp.Sync()
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return err
	}
	if err := checkTarget(path); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
