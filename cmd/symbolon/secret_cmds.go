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
		if en.plain == nil || isDirectory(en.plain) {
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
		t, err := s.e.net.DialMachine(ctx, s.m.State().Server, s.m.Identity())
		if errors.Is(err, machine.ErrUnreachable) {
			t, err = unreachableTransport{err: err}, nil
		}
		if err != nil {
			return nil, err
		}
		s.t = t
	}
	r, err := s.m.Secrets(ctx, s.t, name)
	if err != nil {
		return nil, err
	}
	if r.Offline {
		fmt.Fprintf(s.e.stderr, "symbolon: server unreachable; using secrets cached at %s (valid until %s)\n",
			unix(r.Entry.Fetched), unix(r.Entry.Fetched+r.Entry.TTL))
	}
	return r.Entry.Secrets, nil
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

// resolver resolves references against a source, loading each vault once.
type resolver struct {
	src    source
	vaults map[string][]machine.Secret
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
	for _, s := range list {
		if s.Name != rf.item && !strings.HasPrefix(s.Item.String(), rf.item) {
			continue
		}
		if rf.field == "" {
			v, ok := s.Value()
			if !ok {
				return "", cliError("secret " + rf.item + " has no value")
			}
			return v, nil
		}
		f, ok := s.Field(rf.field)
		if !ok {
			return "", cliError("secret " + rf.item + " has no field " + rf.field)
		}
		return f.Value, nil
	}
	return "", fmt.Errorf("%w: no secret %s in vault %s", sync.ErrNotFound, rf.item, rf.vault)
}

// cmdRead prints one secret (explicitly requested output).
func cmdRead(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "read", "[-n] symbolon://<vault>/<item>[/<field>]")
	noNewline := fs.Bool("n", false, "do not print a trailing newline (e.g. for the Podman shell secret driver)")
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
	v, err := (&resolver{src: src, vaults: map[string][]machine.Secret{}}).value(ctx, rf)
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

// cmdRun runs a command with the secrets of a vault as environment variables of the child only (konzept §8.3):
// each secret whose name is a valid variable name becomes NAME=value; the CLI's own environment is inherited and
// overridden by the secrets.
func cmdRun(ctx context.Context, e *env, args []string) error {
	head, tail, found := splitDash(args)
	fs := flags(e, "run", "--env <vault> -- <command> [args]")
	vault := fs.String("env", "", "vault whose secrets become environment variables")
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
	set := map[string]string{}
	for _, s := range list {
		if !envName.MatchString(s.Name) {
			fmt.Fprintf(e.stderr, "symbolon: skipping secret %q: not a valid variable name\n", s.Name)
			continue
		}
		v, ok := s.Value()
		if !ok {
			continue
		}
		set[s.Name] = v
	}
	var environ []string
	for _, kv := range e.environ() {
		name, _, _ := strings.Cut(kv, "=")
		if _, ok := set[name]; ok {
			continue
		}
		environ = append(environ, kv)
	}
	for k, v := range set {
		environ = append(environ, k+"="+v)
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

// placeholder matches {{ symbolon://… }} in a template.
var placeholder = regexp.MustCompile(`\{\{\s*(symbolon://[^\s}]+)\s*\}\}`)

// cmdInject fills the references of a template into a file with mode 0600 (konzept §8.3). The output is written to
// a temporary file in the target directory and renamed over the target; a symlink at the target is refused.
func cmdInject(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "inject", "-i <template|-> -o <file|->")
	in := fs.String("i", "", "template file ('-' for stdin)")
	out := fs.String("o", "", "output file, written with mode 0600 ('-' for stdout)")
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
	r := &resolver{src: src, vaults: map[string][]machine.Secret{}}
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
	fi, err := os.Lstat(path)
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
