package vaultapp

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/sshlocal"
)

// The SSH agent in the app process (AP 2.12, spec/09). The app is a device of its own: its key settings and its
// signature log are the files of internal/sshlocal in its data directory (07 CS-11), never the CLI's. The agent
// starts with the first unlock at which the agent is on and a key is set to load, and its socket stays open while
// the app runs (S12). Locking the app suspends the agent: decrypted keys and cached confirmations are dropped, the
// public keys of keys set to "unlock on demand" stay listed, and a sign request for one of them runs the app's
// unlock (the key store's prompt). Confirmations are the app's own dialog (ui/), driven by OnSSH and the bindings.

// Limits of the app's agent.
const (
	// confirmTimeout: a dialog without an answer is a denial (SA-18).
	confirmTimeout = 30 * time.Second
	// maxPending bounds the events kept while locked; they are written to the log at the next unlock.
	maxPending = 256
	// maxLifetimeMinutes bounds the lifetime of a key setting (one week).
	maxLifetimeMinutes = 7 * 24 * 60
	// maxLogEntries bounds the entries getSshLog returns.
	maxLogEntries = 500
)

// Agent problems reported by getSshAgent.
const (
	agentBusy        = "busy"        // another agent (the CLI's) serves the socket
	agentUnavailable = "unavailable" // the socket could not be created
	agentIntegrity   = "integrity"   // a file does not open (CS-11), or a sync failed with an attack
)

// Load modes of a key in the app.
const (
	loadOff    = "off"
	loadAlways = "always"
	loadOnce   = "once"
)

// onceKey is a key loaded "once": until the app locks, not recorded in the settings.
type onceKey struct {
	fingerprint string
	lifetime    time.Duration
}

// agentHost is the app's agent and its state. It is guarded by App.mu.
type agentHost struct {
	path    string
	ag      *sshagent.Agent
	ln      agentsock.Accepter // nil while the socket is closed
	cancel  context.CancelFunc
	done    chan struct{}
	problem string
	logBad  bool // the last write of the signature log failed
	loaded  int
	once    map[key]onceKey
	since   map[key]time.Time // when a key with a lifetime was loaded in this unlock
	expired map[key]bool      // keys whose lifetime ended in this unlock
	timers  map[key]Timer
	gen     uint64 // increases at every lock; timers of an older generation do nothing
	pending []sshagent.Event
	titles  map[string]string // fingerprint → item title of the loaded keys (dialog and log)
	dialog  *dialog
	seq     uint64
}

// dialog is the open confirmation.
type dialog struct {
	id       string
	req      sshagent.Request
	title    string
	deadline time.Time
	answer   chan sshagent.Decision
}

// give answers the dialog unless it has an answer already.
func (d *dialog) give(x sshagent.Decision) {
	select {
	case d.answer <- x:
	default:
	}
}

// newAgentHost returns the agent of an App, or nil when the app runs none (no socket path).
func newAgentHost(a *App) *agentHost {
	if a.cfg.AgentSocket == "" {
		return nil
	}
	h := &agentHost{path: a.cfg.AgentSocket, once: map[key]onceKey{}, since: map[key]time.Time{},
		expired: map[key]bool{}, titles: map[string]string{}, timers: map[key]Timer{}}
	h.ag = sshagent.New(sshagent.Config{Now: a.cfg.Clock.Now, Confirmer: confirmer{a}, Unlocker: unlocker{a},
		Log: a.agentLog})
	return h
}

// sshFiles returns the SSH files of the unlocked device.
func (s *session) sshFiles() sshlocal.Files {
	return sshlocal.Files{Store: s.app.files(), StateKey: s.sk, Holder: s.rec.Authority, Now: s.app.cfg.Clock.Now}
}

// agentSyncedLocked follows a sync (and so every unlock): a failure that is an attack or a revocation locks the
// agent (SA-19), otherwise the keys are loaded again. a.mu is held.
func (a *App) agentSyncedLocked(err error) {
	h := a.agent
	if h == nil {
		return
	}
	a.flushPendingLocked()
	if sshlocal.LocksAgent(err) {
		a.agentDropLocked(agentIntegrity)
		return
	}
	a.agentLoadLocked()
}

// flushPendingLocked writes the events of requests made while the app was locked.
func (a *App) flushPendingLocked() {
	h := a.agent
	if len(h.pending) == 0 {
		return
	}
	h.logBad = a.s.sshFiles().Record(h.pending) != nil
	if h.logBad {
		return
	}
	h.pending = nil
}

// agentLoadLocked builds the key set from the settings and the index and loads it; it opens the socket when the
// agent is on and a key loads, and closes it when the agent is off. a.mu is held and the app is unlocked.
func (a *App) agentLoadLocked() {
	h := a.agent
	st, err := a.s.sshFiles().Settings()
	if err != nil {
		a.agentDropLocked(agentIntegrity) // CS-11: a file that does not open stops the agent
		a.agentCloseLocked()
		return
	}
	if st.Disabled {
		a.agentDropLocked("")
		a.agentCloseLocked()
		return
	}
	h.problem = ""
	keys := a.agentKeysLocked(st)
	h.ag.Load(keys)
	h.loaded = len(keys)
	if len(keys) == 0 {
		return
	}
	a.agentOpenLocked()
}

// agentDropLocked locks the agent fully (no key stays listed) and records the problem.
func (a *App) agentDropLocked(problem string) {
	h := a.agent
	h.ag.Lock()
	clear(h.titles)
	h.loaded, h.problem = 0, problem
}

// agentKeysLocked returns the keys to load: the settings of the device and the keys loaded once, without the
// ones whose lifetime ended, the ones whose item is gone (trashed, revoked or stopped vault, other key) and duplicates.
func (a *App) agentKeysLocked(st *sshlocal.Settings) []sshagent.Key {
	h := a.agent
	settings := slices.Clone(st.Keys)
	for k, o := range h.once { // setSSHKey keeps a key either in the settings or here, never in both
		settings = append(settings, sshlocal.KeySetting{Vault: k.vault, Item: k.item, Fingerprint: o.fingerprint,
			Lifetime: uint64(o.lifetime / time.Second)}) //nolint:gosec // G115: bounded by maxLifetimeMinutes
	}
	clear(h.titles)
	var keys []sshagent.Key
	for _, ks := range settings {
		k := key{vault: ks.Vault, item: ks.Item}
		if h.expired[k] {
			continue
		}
		e, ok := a.s.releasableKey(k)
		if !ok {
			continue
		}
		// A vault the org's policy excludes (spec/13 PO-4…PO-6) failed in refresh and has no entries, so the policy of
		// a vault with entries is always held here; ssh_confirm can only tighten (PO-2).
		org, _ := a.s.eng.HeldPolicy(ks.Vault)
		ak, err := sshlocal.Key(e.plain, ks, sshlocal.OrgConfirm(org), true)
		if err != nil {
			continue
		}
		a.agentLifetimeLocked(k, time.Duration(ks.Lifetime)*time.Second) //nolint:gosec // G115: seconds of a setting
		h.titles[ks.Fingerprint] = e.plain.Title
		keys = append(keys, ak)
	}
	return keys
}

// agentLifetimeLocked starts the lifetime of a key when it is loaded for the first time in this unlock.
func (a *App) agentLifetimeLocked(k key, d time.Duration) {
	h := a.agent
	if d <= 0 {
		return
	}
	if _, ok := h.since[k]; ok {
		return
	}
	h.since[k] = a.cfg.Clock.Now()
	gen := h.gen
	h.timers[k] = a.cfg.Clock.AfterFunc(d, func() { a.agentExpire(gen, k) })
}

// agentExpire drops a key whose lifetime ended, unless the app locked since.
func (a *App) agentExpire(gen uint64, k key) {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.agent
	if gen != h.gen {
		return
	}
	h.expired[k] = true
	a.agentLoadLocked()
}

// agentOpenLocked opens the socket and serves it, unless it is open. A live socket of another agent (the CLI's)
// is reported as busy and tried again at the next load.
func (a *App) agentOpenLocked() {
	h := a.agent
	if h.ln != nil {
		return
	}
	l, err := agentsock.Listen(h.path)
	if errors.Is(err, agentsock.ErrRunning) {
		h.problem = agentBusy
		return
	}
	if err != nil {
		h.problem = agentUnavailable
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ag := h.ag
	go func() {
		defer close(done)
		agentsock.Serve(ctx, l, func(ctx context.Context, c *net.UnixConn, p sshagent.Peer) { _ = ag.Serve(ctx, c, p) })
	}()
	h.ln, h.cancel, h.done, h.problem = l, cancel, done, ""
}

// agentCloseLocked closes the socket (the agent is switched off, or the app stops). The listener is closed here,
// so the path is free at once; the connections end in the serving goroutine.
func (a *App) agentCloseLocked() {
	h := a.agent
	if h.ln == nil {
		return
	}
	_ = h.ln.Close()
	h.cancel()
	h.ln = nil
}

// agentLockLocked suspends the agent when the app locks: keys and cached confirmations are dropped, keys set to
// unlock on demand stay listed (S12); keys loaded once, lifetimes and an open dialog end. a.mu is held.
func (a *App) agentLockLocked() {
	h := a.agent
	if h == nil {
		return
	}
	h.ag.Suspend()
	h.gen++
	for _, t := range h.timers {
		t.Stop()
	}
	clear(h.timers)
	clear(h.once)
	clear(h.since)
	clear(h.expired)
	clear(h.titles)
	h.loaded = 0
	if h.dialog != nil {
		h.dialog.give(sshagent.Deny)
	}
}

// Shutdown locks the app and stops its agent: the socket is closed and removed, and every connection ends.
func (a *App) Shutdown() {
	a.Lock()
	a.stopBrowser()
	a.mu.Lock()
	h := a.agent
	if h == nil {
		a.mu.Unlock()
		return
	}
	h.ag.Lock()
	done := h.done
	a.agentCloseLocked()
	a.mu.Unlock()
	if done != nil {
		<-done
	}
}

// agentLog records a signature event (SA-20); while the app is locked it is kept until the next unlock.
func (a *App) agentLog(ev sshagent.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.agent
	if a.s == nil {
		if len(h.pending) < maxPending {
			h.pending = append(h.pending, ev)
		}
		return
	}
	h.logBad = a.s.sshFiles().Record([]sshagent.Event{ev}) != nil
}

// confirmer shows the app's confirmation dialog (SA-18): the UI learns of it through OnSSH and answers through
// AnswerSshConfirmation; no answer within 30 seconds, a lock or the end of the request is a denial.
type confirmer struct{ a *App }

func (c confirmer) Confirm(ctx context.Context, r sshagent.Request) sshagent.Decision {
	a := c.a
	a.mu.Lock()
	if a.s == nil {
		a.mu.Unlock()
		return sshagent.Deny
	}
	h := a.agent
	h.seq++
	d := &dialog{id: strconv.FormatUint(h.seq, 10), req: r, title: h.titles[r.Fingerprint],
		deadline: a.cfg.Clock.Now().Add(confirmTimeout), answer: make(chan sshagent.Decision, 1)}
	h.dialog = d
	t := a.cfg.Clock.AfterFunc(confirmTimeout, func() { d.give(sshagent.Deny) })
	a.mu.Unlock()
	a.cfg.OnSSH(true)
	var dec sshagent.Decision
	select {
	case dec = <-d.answer:
	case <-ctx.Done():
		dec = sshagent.Deny
	}
	t.Stop()
	a.mu.Lock()
	h.dialog = nil
	a.mu.Unlock()
	a.cfg.OnSSH(false)
	return dec
}

// unlocker runs the app's unlock for a sign request while the app is locked (S12): the key store's own prompt is
// the user presence, as for an unlock from the UI. Unlocking loads the keys (agentSyncedLocked).
type unlocker struct{ a *App }

func (u unlocker) Unlock(ctx context.Context) bool {
	u.a.cfg.OnSSH(true)
	err := u.a.Unlock(ctx)
	if err == nil {
		_, err = with(u.a, func(*session) (struct{}, error) { return struct{}{}, nil }) // the first sync loads the keys
	}
	if err == nil || codeOf(err) == CodeCancelled {
		u.a.cfg.OnSSH(false) // the attention ends with the prompt
	} // else the user has to unlock in the app, with a PIN or a security key: the attention stays until the lock changes
	return err == nil
}

// agentStatus is getSshAgent.
func (a *App) agentStatus() (SSHAgentStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return SSHAgentStatus{}, err
	}
	h := a.agent
	if h == nil {
		return SSHAgentStatus{}, nil
	}
	st, err := s.sshFiles().Settings()
	if err != nil {
		return SSHAgentStatus{}, CodeIntegrity
	}
	out := SSHAgentStatus{Available: true, Enabled: !st.Disabled, Running: h.ln != nil, Socket: ptr(h.path),
		LoadedKeys: h.loaded}
	if h.logBad {
		out.Problem = ptr(agentIntegrity)
	}
	if h.problem != "" {
		out.Problem = ptr(h.problem)
	}
	return out, nil
}

// withAgent runs fn on the unlocked session with the agent's settings, saves them and loads the keys again.
func (a *App) withAgent(fn func(s *session, st *sshlocal.Settings) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return err
	}
	if a.agent == nil {
		return CodeUnavailable
	}
	f := s.sshFiles()
	st, err := f.Settings()
	if err != nil {
		return CodeIntegrity
	}
	if err := fn(s, st); err != nil {
		return err
	}
	if err := f.SaveSettings(st); err != nil {
		return err
	}
	a.agentLoadLocked()
	return nil
}

// setAgentEnabled switches the agent on or off (the key settings stay).
func (a *App) setAgentEnabled(on bool) error {
	return a.withAgent(func(_ *session, st *sshlocal.Settings) error {
		st.Disabled = !on
		return nil
	})
}

// sshKeyOf returns the parsed key of a live ssh-key item.
func (s *session) sshKeyOf(itemID string) (*crypto.SSHKey, string, error) {
	e, err := s.item(itemID)
	if err != nil {
		return nil, "", err
	}
	k, err := e.plain.SSHKey()
	if err != nil {
		return nil, "", CodeInvalid
	}
	return k.Key, k.Comment, nil
}

// sshKeyInfo is getSshKey.
func (a *App) sshKeyInfo(itemID string) (SSHKeyInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return SSHKeyInfo{}, err
	}
	e, err := s.item(itemID)
	if err != nil {
		return SSHKeyInfo{}, err
	}
	if typeOf(e.plain) == nil {
		return SSHKeyInfo{}, CodeInvalid
	}
	if *typeOf(e.plain) != "ssh-key" {
		return SSHKeyInfo{}, CodeInvalid
	}
	out := SSHKeyInfo{Load: loadOff, Confirm: true}
	k, err := e.plain.SSHKey()
	if err != nil {
		out.Problem = ptr("invalid")
		return out, nil
	}
	out.KeyType, out.Fingerprint, out.Comment = k.Key.Type(), k.Key.Fingerprint(), k.Comment
	out.PublicKey, out.GitSetup = k.Key.AuthorizedKey(k.Comment), gitSetup(k.Key)
	out.Confirm = sshagent.Effective(sshagent.Local{}, k.Rules).Confirm
	h := a.agent
	if h == nil {
		return out, nil
	}
	out.Available = true
	st, err := s.sshFiles().Settings()
	if err != nil {
		return SSHKeyInfo{}, CodeIntegrity
	}
	a.describeSetting(&out, e.key, k.Rules, st)
	return out, nil
}

// describeSetting fills load mode, lifetime, unlock on demand, confirmation and the loaded state of a key.
func (a *App) describeSetting(out *SSHKeyInfo, k key, rules items.SSHRules, st *sshlocal.Settings) {
	h := a.agent
	if o, ok := h.once[k]; ok {
		out.Load, out.LifetimeMinutes = loadOnce, int(o.lifetime/time.Minute)
	}
	if i := st.Index(k.vault, k.item); i >= 0 {
		ks := st.Keys[i]
		out.Load, out.LifetimeMinutes, out.OnDemand = loadAlways, int(ks.Lifetime/60), ks.OnDemand //nolint:gosec // G115: bounded
		p := sshagent.Effective(ks.Local(), rules)
		out.Confirm = p.Confirm
		if ks.Fingerprint != out.Fingerprint {
			out.Problem = ptr("key-changed")
		} else {
			out.GitSigning = slices.Contains(p.Namespaces, gitNamespace)
		}
	}
	_, out.Loaded = h.titles[out.Fingerprint]
}

// setSSHKey records how this device loads a key (SA-7): "off", "always" (in the settings, with lifetime and unlock
// on demand) or "once" (until the app locks, not recorded).
func (a *App) setSSHKey(itemID string, req SSHKeySettings) error {
	if req.LifetimeMinutes < 0 {
		return CodeInvalid
	}
	if req.LifetimeMinutes > maxLifetimeMinutes {
		return CodeInvalid
	}
	if !slices.Contains([]string{loadOff, loadAlways, loadOnce}, req.Load) {
		return CodeInvalid
	}
	return a.withAgent(func(s *session, st *sshlocal.Settings) error {
		e, err := s.item(itemID)
		if err != nil {
			return err
		}
		k := e.key
		var fp string
		if req.Load != loadOff {
			if _, err := s.releasableItem(itemID); err != nil {
				return err
			}
			sk, _, err := s.sshKeyOf(itemID)
			if err != nil {
				return err
			}
			fp = sk.Fingerprint()
		}
		a.forgetKeyLocked(k)
		var namespaces []string
		if i := st.Index(k.vault, k.item); i >= 0 && st.Keys[i].Fingerprint == fp {
			namespaces = st.Keys[i].Namespaces // what setUpGitSigning allowed, for the same key only
		}
		st.Remove(k.vault, k.item)
		life := time.Duration(req.LifetimeMinutes) * time.Minute
		switch req.Load {
		case loadOnce:
			a.agent.once[k] = onceKey{fingerprint: fp, lifetime: life}
		case loadAlways:
			st.Put(sshlocal.KeySetting{Vault: k.vault, Item: k.item, Fingerprint: fp, Namespaces: namespaces,
				Lifetime: uint64(life / time.Second), OnDemand: req.OnDemand}) //nolint:gosec // G115: bounded above
		}
		return nil
	})
}

// gitNamespace is the namespace of Git's signatures (SA-14 b).
const gitNamespace = "git"

// gitSetup returns the commands that make Git sign with k through the agent. The comment of the key, which anybody with write
// access chooses, is not part of them.
func gitSetup(k *crypto.SSHKey) string {
	return "git config --global gpg.format ssh\ngit config --global user.signingKey 'key::" + k.AuthorizedKey("") +
		"'\ngit config --global commit.gpgSign true\n"
}

// setUpGitSigning lets the key of an item sign Git commits on this device, loading it at every unlock (SA-22), and returns
// the commands for Git. CodeChanged if the item has another key by now than the one with fingerprint, which the user saw.
func (a *App) setUpGitSigning(itemID, fingerprint string) (string, error) {
	var setup string
	err := a.withAgent(func(s *session, st *sshlocal.Settings) error {
		e, err := s.releasableItem(itemID)
		if err != nil {
			return err
		}
		k, _, err := s.sshKeyOf(itemID)
		if err != nil {
			return err
		}
		if k.Fingerprint() != fingerprint {
			return CodeChanged
		}
		a.forgetKeyLocked(e.key)
		st.AllowNamespace(e.vault, e.item, k.Fingerprint(), gitNamespace)
		setup = gitSetup(k)
		return nil
	})
	return setup, err
}

// generateSSHKey writes a new key as an item into a vault. Making an RSA key takes seconds, so the app is not locked for it.
func (b *Bindings) generateSSHKey(ctx context.Context, vaultID, title, comment, kind string) (string, error) {
	title = strings.TrimSpace(title)
	if title == "" || !sshagent.CommentOK(comment) {
		return "", CodeInvalid
	}
	k, err := crypto.GenerateSSHKey(kind)
	if err != nil {
		return "", CodeInvalid
	}
	return online(b.app, ctx, func(ctx context.Context, s *session) (string, error) {
		vault, _ := parseID(vaultID) // no vault has the zero id
		return s.add(ctx, vault, devicelayer.SSHKeyItem(title, k.MarshalOpenSSH(comment, nil), k.AuthorizedKey(comment), ""))
	})
}

// saveSSHKey asks for a file and writes the private key of an item into it, with the item's passphrase if it has one. It
// reports whether the user chose a file.
func (a *App) saveSSHKey(ctx context.Context, itemID, pin string) (bool, error) {
	key := func(s *session) (string, error) {
		e, err := s.releasableItem(itemID)
		if err != nil {
			return "", err
		}
		if err := devicelayer.MayExport(s.eng, e.vault); err != nil {
			return "", err
		}
		k, err := e.plain.SSHKey()
		if err != nil {
			return "", CodeInvalid
		}
		pass := ""
		for _, f := range e.plain.Fields {
			if f.Kind == items.KindPassphrase { // at most one: SSHKey
				pass = f.Value
			}
		}
		return k.Key.MarshalOpenSSH(k.Comment, []byte(pass)), nil
	}
	if _, err := with(a, key); err != nil {
		return false, err
	}
	return a.saveSecret(ctx, pin, "SSH-Schlüssel exportieren", "id_symbolon", func(_ context.Context, s *session, w io.Writer) error {
		text, err := key(s)
		if err != nil {
			return err
		}
		_, err = io.WriteString(w, text)
		return err
	})
}

// forgetKeyLocked ends the "once" load, the lifetime and the expiry of a key whose setting changes.
func (a *App) forgetKeyLocked(k key) {
	h := a.agent
	if t, ok := h.timers[k]; ok {
		t.Stop()
	}
	delete(h.timers, k)
	delete(h.once, k)
	delete(h.since, k)
	delete(h.expired, k)
}

// sshPublicKey returns the authorized_keys line of an ssh-key item.
func (a *App) sshPublicKey(itemID string) (string, error) {
	return with(a, func(s *session) (string, error) {
		k, comment, err := s.sshKeyOf(itemID)
		if err != nil {
			return "", err
		}
		return k.AuthorizedKey(comment), nil
	})
}

// signKind names the kind of a signature for the UI.
func signKind(k crypto.SSHSignKind) string {
	switch k {
	case crypto.SSHSignUserauth:
		return "login"
	case crypto.SSHSignSSHSIG:
		return "signature"
	}
	return "unknown"
}

// sshLog is getSshLog: the newest entries of the local signature log first (SA-20).
func (a *App) sshLog() ([]SSHLogEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return nil, err
	}
	if a.agent == nil {
		return []SSHLogEntry{}, nil
	}
	l, err := s.sshFiles().Log()
	if err != nil {
		return nil, CodeIntegrity
	}
	out := []SSHLogEntry{}
	for _, e := range slices.Backward(l.Entries) {
		if len(out) == maxLogEntries {
			break
		}
		v := SSHLogEntry{At: iso(time.Unix(int64(e.Time), 0)), Fingerprint: e.Fingerprint, //nolint:gosec // G115: seconds
			Kind: signKind(crypto.SSHSignKind(e.Kind)), User: sshagent.Clean(e.User), Namespace: e.Namespace, //nolint:gosec // G115: a kind
			Destination: e.Destination, Forwarded: e.Forwarded, Program: sshagent.Clean(e.Program), Allowed: e.Allowed,
			Reason: e.Reason}
		if t, ok := a.agent.titles[e.Fingerprint]; ok {
			v.Title = ptr(t)
		}
		out = append(out, v)
	}
	return out, nil
}

// sshConfirmation is getSshConfirmation: the open dialog, null if there is none.
func (a *App) sshConfirmation() (*SSHConfirmation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.session(); err != nil {
		return nil, err
	}
	if a.agent == nil {
		return nil, nil
	}
	d := a.agent.dialog
	if d == nil {
		return nil, nil
	}
	r := d.req
	return &SSHConfirmation{ID: d.id, Title: d.title, Comment: sshagent.Clean(r.Comment), Fingerprint: r.Fingerprint,
		Kind: signKind(r.Kind), User: sshagent.Clean(r.User), Namespace: r.Namespace, Destination: r.Destination,
		Forwarded: r.Forwarded, Unbound: r.Unbound, Program: sshagent.Clean(r.Program), ExpiresAt: iso(d.deadline)}, nil
}

// Answers of a confirmation dialog.
var decisions = map[string]sshagent.Decision{"once": sshagent.Once, "ten-minutes": sshagent.TenMinutes,
	"deny": sshagent.Deny}

// answerSSH answers the open dialog id.
func (a *App) answerSSH(id, decision string) error {
	dec, ok := decisions[decision]
	if !ok {
		return CodeInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.session(); err != nil {
		return err
	}
	if a.agent == nil {
		return CodeNotFound
	}
	d := a.agent.dialog
	if d == nil {
		return CodeNotFound
	}
	if d.id != id {
		return CodeNotFound
	}
	d.give(dec)
	return nil
}

// agentReloadLocked loads the keys again after a write (a changed, trashed or purged item); a.mu is held. An agent that a
// sync locked (09 SA-19) stays locked until a sync succeeds.
func (a *App) agentReloadLocked() {
	if a.agent == nil || a.agent.problem == agentIntegrity {
		return
	}
	a.agentLoadLocked()
}
