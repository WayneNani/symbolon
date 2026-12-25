package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	stdsync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/sshlocal"
)

// The SSH agent of the CLI (spec/09, AP 2.11b): symbolon ssh-key load|unload|log and symbolon ssh-agent.

// askpassTimeout is how long a confirmation dialog waits (SA-18).
const askpassTimeout = 30 * time.Second

// sshKeyLoad records that this device loads a key into its agent, with the device's own rules (SA-7).
func sshKeyLoad(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-key load", "<item> [--vault V] [--no-confirm] [--allow-forwarding] [--allow-sha1] "+
		"[--namespace NS]... [--host FILE.pub]... [--ca FILE.pub]...")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	noConfirm := fs.Bool("no-confirm", false, "sign without asking (the item can still require a confirmation)")
	fwd := fs.Bool("allow-forwarding", false, "allow use through 'ssh -A' (forwarded agent)")
	sha1 := fs.Bool("allow-sha1", false, "allow RSA signatures with SHA-1 (ssh-rsa) for old servers")
	var ns, hosts, cas multi
	fs.Var(&ns, "namespace", "allow SSHSIG signatures in this namespace (repeatable; git: commit signing)")
	fs.Var(&hosts, "host", "allow only this destination host key (.pub file; repeatable)")
	fs.Var(&cas, "ca", "allow destinations with a host certificate of this CA (.pub file; repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	for _, n := range ns {
		if !crypto.SSHNamespaceOK(n) {
			return usageErr("invalid namespace %q", n)
		}
	}
	rules, err := hostRules(hosts, cas)
	if err != nil {
		return err
	}
	x, vault, id, p, err := openItem(ctx, e, *vaultName, pos)
	if err != nil {
		return err
	}
	k, err := p.SSHKey()
	if err != nil {
		return err
	}
	ks := keySetting{Vault: vault, Item: id, Fingerprint: k.Key.Fingerprint(), NoConfirm: *noConfirm, Forwarding: *fwd,
		SHA1: *sha1, Namespaces: ns, Hosts: rules}
	if err := x.putSetting(ks); err != nil {
		return err
	}
	pol := sshagent.Effective(ks.Local(), k.Rules)
	fmt.Fprintf(e.stdout, "%q (%s) is loaded into the agent of this device: %s.\n", p.Title, ks.Fingerprint, describePolicy(pol))
	return nil
}

// putSetting stores a key setting, replacing the one of the same item.
func (x *device) putSetting(ks keySetting) error {
	s, err := x.settings()
	if err != nil {
		return err
	}
	s.Put(ks)
	return x.saveSettings(s)
}

// hostRules reads the .pub files of --host and --ca.
func hostRules(hosts, cas []string) ([]items.SSHHostRule, error) {
	var out []items.SSHHostRule
	for _, list := range []struct {
		files []string
		ca    bool
	}{{hosts, false}, {cas, true}} {
		for _, f := range list.files {
			b, err := readKeyFile(f)
			if err != nil {
				return nil, err
			}
			blob, _, err := crypto.ParseSSHAuthorizedKey(string(b))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			out = append(out, items.SSHHostRule{Key: blob, CA: list.ca})
		}
	}
	return out, nil
}

// describePolicy summarises an effective policy for the user.
func describePolicy(p sshagent.Policy) string {
	parts := []string{"confirmation per use"}
	if !p.Confirm {
		parts[0] = "no confirmation"
	}
	if p.Forwarding {
		parts = append(parts, "forwarding allowed")
	}
	if p.SHA1 {
		parts = append(parts, "SHA-1 allowed")
	}
	if len(p.Namespaces) > 0 {
		parts = append(parts, "signature namespaces "+strings.Join(p.Namespaces, ", "))
	}
	if p.Restricted {
		parts = append(parts, fmt.Sprintf("%d allowed destinations", len(p.Hosts)))
	}
	return strings.Join(parts, ", ")
}

// sshKeyUnload removes the setting of a key: the agent no longer loads it on this device.
func sshKeyUnload(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-key unload", "<item> [--vault V]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	x, vault, id, p, err := openItem(ctx, e, *vaultName, pos)
	if err != nil {
		return err
	}
	s, err := x.settings()
	if err != nil {
		return err
	}
	if !s.Remove(vault, id) {
		return cliError(fmt.Sprintf("%q is not loaded on this device", p.Title))
	}
	if err := x.saveSettings(s); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "%q is no longer loaded into the agent of this device.\n", p.Title)
	return nil
}

// sshKeyLog prints the local signature log (SA-20).
func sshKeyLog(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-key log", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	l, err := x.sshFiles().Log()
	if err != nil {
		return err
	}
	for _, en := range l.Entries {
		what := "login as " + en.User + " to " + orNone(en.Destination)
		if en.Kind == uint64(crypto.SSHSignSSHSIG) {
			what = "signature, namespace " + en.Namespace
		}
		result := "allowed"
		if !en.Allowed {
			result = "refused (" + en.Reason + ")"
		}
		fmt.Fprintf(e.stdout, "%s  %s  %s  %s  %s\n", unix(en.Time), en.Fingerprint, oneLine(what),
			oneLine(orNone(en.Program)), oneLine(result))
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// agentRun is a running agent of the CLI: the device, the agent and the sync state.
type agentRun struct {
	e        *env
	x        *device
	ag       *sshagent.Agent
	interval time.Duration
	askpass  string
	mu       stdsync.Mutex // the device: sync, key loading, log
	last     time.Time     // last sync
}

// cmdSSHAgent runs the agent in the foreground (SA-9…SA-21) until it is interrupted or its lifetime ends.
func cmdSSHAgent(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "ssh-agent", "[--socket PATH] [--timeout DURATION] [--sync DURATION]")
	socket := fs.String("socket", "", "socket path (default: $XDG_RUNTIME_DIR/symbolon/ssh-agent.sock, on macOS ~/.symbolon/s/agent.sock)")
	timeout := fs.Duration("timeout", 0, "lock the agent and stop after this time, e.g. 8h (default: never)")
	interval := fs.Duration("sync", 5*time.Minute, "sync at this interval and before a signature after it (0: only at start)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("ssh-agent takes no arguments")
	}
	path := *socket
	if path == "" {
		path, err = agentsock.Path(e.getenv, runtime.GOOS)
		if err != nil {
			return err
		}
	}
	// The desktop app (or another symbolon ssh-agent) already serves the socket: no second agent (plan 2.12).
	if symbolon, _ := agentsock.Probe(path); symbolon {
		fmtNotice(e, "ssh-agent: a Symbolon agent (the desktop app?) already serves this socket; not starting another")
		fmt.Fprintf(e.stdout, "SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\n", shellQuote(path))
		return nil
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := agentsock.Harden(); err != nil {
		return err
	}
	r := &agentRun{e: e, x: x, interval: *interval, askpass: e.getenv("SSH_ASKPASS"), last: e.now()}
	// The lifetime is the process's: serve locks and stops at --timeout (the agent's own lifetime would restart
	// with every reload after a sync).
	cfg := sshagent.Config{Now: e.now, Log: r.log, Refresh: r.refresh}
	if r.askpass != "" {
		cfg.Confirmer = r
	}
	r.ag = sshagent.New(cfg)
	if err := r.reload(); err != nil {
		return err
	}
	e.unlock() // the agent runs for hours; every sync takes the lock for itself (sync)
	l, err := agentsock.Listen(path)
	if err != nil {
		return err
	}
	l.Rejected = func(p sshagent.Peer) {
		fmtNotice(e, fmt.Sprintf("ssh-agent: refused a connection of user %d (pid %d)", p.UID, p.PID))
	}
	fmt.Fprintf(e.stdout, "SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\n", shellQuote(path))
	return r.serve(ctx, l, *timeout)
}

// shellQuote quotes a path for sh.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// serve accepts connections until ctx ends or the lifetime is over, then locks the agent and closes everything.
func (r *agentRun) serve(ctx context.Context, l agentsock.Accepter, lifetime time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg stdsync.WaitGroup
	if lifetime > 0 {
		wg.Go(func() {
			_ = r.e.sleep(ctx, lifetime)
			cancel()
		})
	}
	if r.interval > 0 {
		wg.Go(func() { r.periodic(ctx) })
	}
	agentsock.Serve(ctx, l, func(ctx context.Context, c *net.UnixConn, peer sshagent.Peer) {
		_ = r.ag.Serve(ctx, c, peer)
	})
	cancel()
	r.ag.Lock()
	wg.Wait()
	fmtNotice(r.e, "ssh-agent stopped; the keys are dropped")
	return nil
}

// periodic syncs at the interval until ctx ends.
func (r *agentRun) periodic(ctx context.Context) {
	for r.e.sleep(ctx, r.interval) == nil {
		r.mu.Lock()
		r.sync(ctx)
		r.mu.Unlock()
	}
}

// refresh runs before every sign request: a sync once the interval has passed since the last one (SA-19).
func (r *agentRun) refresh(ctx context.Context) {
	if r.interval == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.e.now().Sub(r.last) < r.interval {
		return
	}
	r.sync(ctx)
}

// sync refreshes the device and reloads the keys; callers hold mu. While another command works on the data directory
// the keys stay as they are, and the next request tries again.
func (r *agentRun) sync(ctx context.Context) {
	last := r.last
	r.last = r.e.now()
	err := r.update(ctx)
	if err == nil {
		return
	}
	if errors.Is(err, sync.ErrLocked) {
		r.last = last
	}
	if errors.Is(err, errRemoved) || sshlocal.LocksAgent(err) {
		r.ag.Lock()
		fmtNotice(r.e, "ssh-agent: locked: "+describe(err))
		return
	}
	fmtNotice(r.e, "ssh-agent: sync failed, keys kept: "+describe(err))
}

// update syncs the device under the lock of the data directory, on the state as it is stored now (07 CS-4a): what other
// commands wrote since the last sync is taken over, not overwritten.
func (r *agentRun) update(ctx context.Context) error {
	release, err := sync.Lock(ctx, r.x.h.files(), lockSession, agentWait)
	if err != nil {
		return err
	}
	defer release()
	err = r.x.eng.CheckStored()
	if errors.Is(err, sync.ErrStateChanged) {
		err = r.x.reload(ctx)
	} else if err == nil {
		err = r.x.refresh(ctx)
	}
	if self, _ := r.x.d.Log().Authority(r.x.d.Authority()); self.Removed {
		return errRemoved // whatever the sync failed with after it learned this
	}
	if err != nil {
		return err
	}
	return r.reload()
}

// reload builds the key set from the vaults and the device settings and loads it (callers hold mu or run before
// serving).
func (r *agentRun) reload() error {
	keys, notes, err := r.x.agentKeys(r.askpass != "")
	if err != nil {
		return err
	}
	for _, n := range notes {
		fmtNotice(r.e, "ssh-agent: "+n)
	}
	r.ag.Load(keys)
	return nil
}

// log records a signature event (SA-20).
func (r *agentRun) log(ev sshagent.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.x.record([]sshagent.Event{ev}); err != nil {
		fmtNotice(r.e, "ssh-agent: log: "+err.Error())
	}
}

// Confirm runs SSH_ASKPASS like ssh-agent -c (SA-18): SSH_ASKPASS_PROMPT=confirm, exit status 0 is "once"; no
// answer within 30 seconds is a denial.
func (r *agentRun) Confirm(ctx context.Context, q sshagent.Request) sshagent.Decision {
	ctx, cancel := context.WithTimeout(ctx, askpassTimeout)
	defer cancel()
	environ := append(r.e.environ(), "SSH_ASKPASS_PROMPT=confirm")
	quiet := *r.e
	quiet.stdin, quiet.stdout, quiet.stderr = strings.NewReader(""), io.Discard, io.Discard
	type answer struct {
		code int
		err  error
	}
	ch := make(chan answer, 1)
	go func() {
		code, err := r.e.exec(ctx, &quiet, r.askpass, []string{q.Prompt()}, environ)
		ch <- answer{code, err}
	}()
	select {
	case <-ctx.Done():
		return sshagent.Deny // the dialog may stay open; its answer no longer counts
	case a := <-ch:
		if a.err != nil {
			return sshagent.Deny
		}
		if a.code != 0 {
			return sshagent.Deny
		}
		return sshagent.Once
	}
}

// agentVaults returns the vaults whose keys the agent may load: the personal vault, the own secrets vaults and the
// vaults shared with the account that the last sync granted.
func (x *device) agentVaults() ([]logs.ID, error) {
	dir, err := x.directory()
	if err != nil {
		return nil, err
	}
	return append(append([]logs.ID{x.personal()}, dirIDs(dir)...), x.shared...), nil
}

// agentKeys returns the keys of the device settings that are loadable now, and a note for every setting that is not.
func (x *device) agentKeys(askpass bool) ([]sshagent.Key, []string, error) {
	s, err := x.settings()
	if err != nil {
		return nil, nil, err
	}
	vaults, err := x.agentVaults()
	if err != nil {
		return nil, nil, err
	}
	var keys []sshagent.Key
	var notes []string
	for _, ks := range s.Keys {
		k, note, err := x.settingKey(vaults, ks, askpass)
		if err != nil {
			return nil, nil, err
		}
		if note != "" {
			notes = append(notes, shortID(ks.Item)+": "+note)
			continue
		}
		keys = append(keys, k)
	}
	return keys, notes, nil
}

// settingKey loads the key of one setting, or says why it is not loaded.
func (x *device) settingKey(vaults []logs.ID, ks keySetting, askpass bool) (sshagent.Key, string, error) {
	if !slices.Contains(vaults, ks.Vault) {
		return sshagent.Key{}, "no access to its vault (revoked?); not loaded", nil
	}
	org, err := x.eng.HeldPolicy(ks.Vault)
	if err != nil {
		return sshagent.Key{}, "not loaded: " + describe(err), nil // 13 PO-4…PO-6
	}
	if err, waits := x.waiting[ks.Vault]; waits {
		return sshagent.Key{}, "not loaded: " + describe(err), nil // 04 HD-11: the other keys stay available
	}
	es, err := x.entries(ks.Vault)
	if err != nil {
		return sshagent.Key{}, "", err
	}
	i := slices.IndexFunc(es, func(en entry) bool { return en.id == ks.Item })
	if i < 0 {
		return sshagent.Key{}, "the item is gone; not loaded", nil
	}
	p := es[i].plain
	if p == nil {
		return sshagent.Key{}, "the item is not supported by this version; not loaded", nil
	}
	k, err := sshlocal.Key(p, ks, sshlocal.OrgConfirm(org), askpass)
	switch {
	case errors.Is(err, sshlocal.ErrChanged):
		return sshagent.Key{}, "the key in the item changed; not loaded until 'symbolon ssh-key load' again", nil
	case errors.Is(err, sshlocal.ErrNoConfirm):
		return sshagent.Key{}, "needs a confirmation and SSH_ASKPASS is not set; not loaded", nil
	case err != nil:
		return sshagent.Key{}, "not loaded: " + err.Error(), nil
	}
	return k, "", nil
}
