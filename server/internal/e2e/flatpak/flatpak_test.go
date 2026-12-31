// Package flatpak_test is the smoke test of the desktop app in its Flatpak sandbox (OI-162, docs/release.md
// "Flatpak"). It runs only inside the flatpak-github-actions image (packaging/flatpak/smoke.sh, make flatpak-smoke)
// with the bundle installed for a throwaway user; elsewhere it skips.
//
// The test binary plays two roles. Outside the sandbox it is the host: a private session bus with a Secret Service
// and a private system bus with logind's name, the API server over TLS against Postgres, and the bus names the
// manifest does not grant. It copies itself into the app's own data directory (~/.var/app/space.symbolon.Desktop,
// which every Flatpak app sees without a permission) and starts that copy as the driver with
// `flatpak run --command=…`: the installed bundle's sandbox with exactly its permissions, nothing added. The driver
// runs the desktop app's backend (internal/vaultapp with the Secret Service key store and the agent socket of
// internal/agentsock, as desktop/main.go wires them) and plays the user: it creates an account at the server,
// locks and unlocks, puts an SSH key into the vault, loads it into the agent and confirms the agent's dialog.
// The webview is not driven; the shell's own start is covered by tools/desktop/smoke.sh.
//
// Checked: the bundle's permissions are exactly those of the manifest; the account reaches the server through the
// sandbox's network; the platform secret is written to and read back from the Secret Service through the sandbox's
// D-Bus filter, while names the manifest does not grant are refused on both buses; the agent's socket, which the
// app opens at $XDG_RUNTIME_DIR/app/space.symbolon.Desktop/symbolon/ssh-agent.sock inside the sandbox, is usable
// from outside: ssh-add lists the key, a login signature is made after the app's confirmation and verifies with
// openssl, SSHSIG without a namespace rule is refused (OI-123); the socket is removed when the app shuts down.
//
// The FIDO device broker (spec/27, OI-280), installed from its own bundle: its permissions are exactly those of
// HB-9; the session bus knows its exported D-Bus service file and nobody owns the name; the app's call of
// ListFIDODevices, through the app's own D-Bus proxy and without --talk-name (the name lies below the app id),
// activates the broker, which owns the name through its own proxy and answers with an empty list (no key in the
// container): not ServiceUnknown, not AccessDenied. After its idle time (60 s, 27 HB-1) it gives up the name and
// exits. Then the descriptor path: a stand-in broker (internal/hidbroker/hidbrokertest, the broker's own Serve with
// a pipe instead of a hidraw node; only in this test binary, never in a release) runs in the broker's sandbox and
// owns the name; the app's OpenFIDODevice receives the pipe's descriptor through both proxies and its check of
// 27 HB-3 (hidraw.FromFD) refuses it in the sandbox as "not a character device"; the stand-in gives the name up
// with ReleaseName through its proxy.
package flatpak_test

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/hidbroker"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus/secretbustest"
	"github.com/WayneNani/symbolon/internal/vaultapp"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
	"github.com/WayneNani/symbolon/server/internal/translog"
)

const (
	appID = "space.symbolon.Desktop"
	// envSmoke is set by packaging/flatpak/smoke.sh once the bundles are installed; envDriver marks a driver in a
	// sandbox and says which (driverApp, driverBroker, driverFake). The server, invite and CA reach the driver
	// through flatpak run --env, and envBroker tells driverBroker which answer of the broker to expect.
	envSmoke  = "SYMBOLON_FLATPAK_SMOKE"
	envDriver = "SYMBOLON_FLATPAK_DRIVER"
	envServer = "SYMBOLON_FLATPAK_SERVER"
	envInvite = "SYMBOLON_FLATPAK_INVITE"
	envBroker = "SYMBOLON_FLATPAK_BROKER"
	// driverApp plays the user in the app's sandbox, driverBroker asks the device broker for the security keys from
	// the app's sandbox (as the app does at a ceremony), driverFake is the stand-in broker in the broker's sandbox.
	driverApp    = "app"
	driverBroker = "broker"
	driverFake   = "fake-broker"
	// What driverBroker expects: the real broker's empty list, or the stand-in's pipe, refused by the app's check.
	brokerEmpty = "empty"
	brokerPipe  = "pipe"
	handle      = "flatpak-smoke"
	// namespace of the ssh-keygen -Y signature the agent must refuse.
	namespace = "symbolon-flatpak-smoke"
	// event prefixes a line of the driver for the host (the rest of its output is go test's).
	event = "smoke-event "
	// refused is the error the sandbox's D-Bus proxy (xdg-dbus-proxy) answers for a name the policy hides.
	refused = "org.freedesktop.DBus.Error.ServiceUnknown"
)

// The bus names the manifest grants, and names it does not: an ordinary desktop service, a name below the granted
// Secret Service name (the grant is that one name, no prefix) and the portal backend behind the Secret portal on the
// session bus; systemd on the system bus. Outside the sandbox every one of them answers.
var (
	sessionAllowed   = "org.freedesktop.secrets"
	sessionForbidden = []string{"org.freedesktop.Notifications", "org.freedesktop.secrets.Extra",
		"org.freedesktop.impl.portal.Secret"}
	systemAllowed   = "org.freedesktop.login1"
	systemForbidden = []string{"org.freedesktop.systemd1"}
)

// permissions is `flatpak info --show-permissions` of the bundle: finish-args of
// packaging/flatpak/space.symbolon.Desktop.yml. A change there must change this too (and be argued in the spec).
const permissions = `[Context]
shared=ipc;network;
sockets=fallback-x11;wayland;
devices=dri;

[Session Bus Policy]
org.freedesktop.secrets=talk

[System Bus Policy]
org.freedesktop.login1=talk
`

// hidPermissions is the same for the device broker: packaging/flatpak/space.symbolon.Desktop.Hid.yml, exactly the
// permissions of spec/27 HB-9 (--unshare=network and --unshare=ipc are the default, so flatpak lists no "shared").
const hidPermissions = `[Context]
devices=all;

[Session Bus Policy]
space.symbolon.Desktop.Hid=own
`

// ready is the driver's report once the agent serves the key.
type ready struct {
	Socket      string `json:"socket"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
}

func TestFlatpakSandbox(t *testing.T) {
	switch os.Getenv(envDriver) {
	case "":
	case driverApp:
		drive(t)
		return
	case driverBroker:
		callBroker(t)
		return
	case driverFake:
		fakeBroker(t)
		return
	default:
		t.Fatalf("%s=%q", envDriver, os.Getenv(envDriver))
	}
	if os.Getenv(envSmoke) == "" {
		t.Skip(envSmoke + " is not set: runs inside the Flatpak image only (make flatpak-smoke)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	out, err := exec.CommandContext(ctx, "flatpak", "info", "--show-permissions", appID).Output()
	must(t, err)
	if strings.TrimSpace(string(out)) != strings.TrimSpace(permissions) {
		t.Fatalf("permissions of the installed bundle:\n%s\nwant:\n%s", out, permissions)
	}
	out, err = exec.CommandContext(ctx, "flatpak", "info", "--show-permissions", hidbroker.Name).Output()
	must(t, err)
	if strings.TrimSpace(string(out)) != strings.TrimSpace(hidPermissions) {
		t.Fatalf("permissions of the installed broker:\n%s\nwant:\n%s", out, hidPermissions)
	}

	// The buses: flatpak run puts its filtering proxy in front of exactly these. The session bus activates what
	// Flatpak exported (the device broker's D-Bus service file), as a desktop session's bus does.
	session := secretbustest.ActivationBus(t, filepath.Join(os.Getenv("HOME"), ".local", "share", "flatpak",
		"exports", "share", "dbus-1", "services"))
	system := secretbustest.Bus(t)
	secrets := secretbustest.StartSecrets(t, session)
	secretbustest.Own(t, system, systemAllowed)
	for _, n := range sessionForbidden {
		secretbustest.Own(t, session, n)
	}
	for _, n := range systemForbidden {
		secretbustest.Own(t, system, n)
	}
	for bus, names := range map[string][]string{session: append([]string{sessionAllowed}, sessionForbidden...),
		system: append([]string{systemAllowed}, systemForbidden...)} {
		for _, n := range names {
			if err := secretbustest.Ping(ctx, bus, n); err != nil {
				t.Fatalf("%s does not answer outside the sandbox: %v", n, err)
			}
		}
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", session)
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", system)

	shippedApp(ctx, t)

	srv, invite := server(t)
	smoke := filepath.Join(os.Getenv("HOME"), ".var", "app", appID, "smoke")
	must(t, os.MkdirAll(smoke, 0o700))
	self, err := os.Executable()
	must(t, err)
	driver := filepath.Join(smoke, "driver")
	must(t, copyFile(self, driver, 0o700))
	ca := filepath.Join(smoke, "ca.pem")
	must(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))

	cmd := exec.CommandContext(ctx, "flatpak", "run", "--command="+driver, "--env="+envDriver+"="+driverApp,
		"--env="+envServer+"="+srv.URL, "--env="+envInvite+"="+invite, "--env=SSL_CERT_FILE="+ca,
		appID, "-test.run=^TestFlatpakSandbox$", "-test.count=1", "-test.timeout=4m")
	stdin, err := cmd.StdinPipe()
	must(t, err)
	stdout, err := cmd.StdoutPipe()
	must(t, err)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	must(t, cmd.Start())
	events, output := readEvents(stdout)
	fail := func(format string, args ...any) {
		t.Helper()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf(format+"\ndriver output:\n%s\ndriver stderr:\n%s", append(args, output(), stderr.String())...)
	}
	next := func(want string) []byte {
		t.Helper()
		select {
		case e, ok := <-events:
			if !ok {
				fail("the driver ended before %q", want)
			}
			if e.kind != want {
				fail("driver event %q, want %q", e.kind, want)
			}
			return e.body
		case <-ctx.Done():
			fail("no %q from the driver", want)
		}
		return nil
	}

	var r ready
	must(t, json.Unmarshal(next("ready"), &r))
	// The socket the app opened in the sandbox, as the host sees it (docs/desktop.md: IdentityAgent).
	host := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "app", appID, "symbolon", "ssh-agent.sock")
	if fi, err := os.Lstat(host); err != nil || fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o600 {
		fail("agent socket on the host %s: %v %v", host, fi, err)
	}
	if r.Socket != filepath.Join("/run/user", fmt.Sprint(os.Getuid()), "app", appID, "symbolon", "ssh-agent.sock") {
		fail("agent socket in the sandbox %s", r.Socket)
	}
	env := append(os.Environ(), "SSH_AUTH_SOCK="+host)
	list := exec.CommandContext(ctx, "ssh-add", "-l")
	list.Env = env
	got, err := list.CombinedOutput()
	if err != nil || !strings.Contains(string(got), " "+r.Fingerprint+" ") {
		fail("ssh-add -l: %v\n%s", err, got)
	}
	work := t.TempDir()
	pub, msg := filepath.Join(work, "key.pub"), filepath.Join(work, "message")
	must(t, os.WriteFile(pub, []byte(r.PublicKey+"\n"), 0o600))
	must(t, os.WriteFile(msg, []byte("signed through the Flatpak sandbox\n"), 0o600))
	// SSHSIG (Git signing) needs a namespace in the device's rules, which the app cannot set yet (OI-123): the agent
	// refuses without a dialog (spec/09 SA-8).
	sshsig := exec.CommandContext(ctx, "ssh-keygen", "-q", "-Y", "sign", "-n", namespace, "-f", pub, msg)
	sshsig.Env = env
	if out, err := sshsig.CombinedOutput(); err == nil {
		fail("ssh-keygen -Y sign without a namespace rule succeeded\n%s", out)
	}
	// A login signature: the user authentication request of an SSH client without a session binding, sent from
	// outside the sandbox. The app asks before it signs (SA-14, SA-18); the driver confirms once and reports what the
	// dialog showed. openssl verifies the signature against the listed public key.
	blob, _, err := crypto.ParseSSHAuthorizedKey(r.PublicKey)
	must(t, err)
	data := loginData(blob)
	signed := make(chan signResult, 1)
	go func() { signed <- agentSign(host, blob, data) }()
	var confirm vaultapp.SSHConfirmation
	select {
	case res := <-signed:
		fail("sign answered before the confirmation: %+v", res)
	case e, ok := <-events:
		if !ok || e.kind != "confirm" {
			fail("driver event %+v, want the confirmation", e)
		}
		must(t, json.Unmarshal(e.body, &confirm))
	case <-ctx.Done():
		fail("no confirmation from the driver")
	}
	if confirm.Kind != "login" || confirm.User != "git" || !confirm.Unbound || confirm.Fingerprint != r.Fingerprint {
		fail("confirmation %+v", confirm)
	}
	res := <-signed
	if res.err != nil {
		fail("sign request: %v", res.err)
	}
	must(t, verifyEd25519(ctx, work, blob, data, res.sig))

	// Shutdown: the driver closes the agent, which removes the socket.
	must(t, stdin.Close())
	next("done")
	if err := cmd.Wait(); err != nil {
		t.Fatalf("driver: %v\n%s\n%s", err, output(), stderr.String())
	}
	if _, err := os.Lstat(host); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("agent socket left after shutdown: %v", err)
	}

	// Outside effects: the account exists at the server, the platform secret is the app's item in its own
	// collection, written once and read back at the unlock.
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cl, err := client.New(client.Config{Server: srv.URL, RootCAs: pool})
	must(t, err)
	if _, err := cl.ResolveAccount(ctx, handle); err != nil {
		t.Fatalf("account at the server: %v", err)
	}
	stored := secrets.Items()
	if len(stored) != 1 || stored[0].Collection != keystore.CollectionLabel ||
		stored[0].Attributes["application"] != "space.symbolon.desktop" {
		t.Fatalf("Secret Service items %+v", stored)
	}
	calls := secrets.Calls()
	for _, want := range []string{"OpenSession:plain", "CreateCollection", "CreateItem", "SearchItems", "GetSecret"} {
		if !slices.Contains(calls, want) {
			t.Fatalf("Secret Service calls %v, missing %s", calls, want)
		}
	}

	brokerPath(t, session, driver)
}

// shippedApp starts the shipped binary (the bundle's command) in its sandbox on a private X server and waits until
// it is through the start of its window: the start hook asks logind for the session, which the system bus's owner of
// org.freedesktop.login1 does not answer, so the app reports "no logind session" (desktop/main.go watchLock). By
// then it has found the Secret Service through the filter and opened the browser extension's socket at the Flatpak
// path (agentsock.BrowserPath with FLATPAK_ID), visible from the host. Then the instance is killed.
func shippedApp(ctx context.Context, t *testing.T) {
	t.Helper()
	// Xvfb reports its display number on the pipe once it accepts clients (-displayfd).
	r, w, err := os.Pipe()
	must(t, err)
	xvfb := exec.CommandContext(ctx, "Xvfb", "-displayfd", "3", "-screen", "0", "1280x800x24", "-nolisten", "tcp")
	xvfb.ExtraFiles = []*os.File{w}
	must(t, xvfb.Start())
	_ = w.Close()
	t.Cleanup(func() { _ = xvfb.Process.Kill(); _ = xvfb.Wait() })
	display, err := bufio.NewReader(r).ReadString('\n')
	_ = r.Close()
	if err != nil {
		t.Fatalf("Xvfb: %v", err)
	}

	cmd := exec.CommandContext(ctx, "flatpak", "run", appID)
	cmd.Env = append(os.Environ(), "DISPLAY=:"+strings.TrimSpace(display))
	stderr, err := cmd.StderrPipe()
	must(t, err)
	must(t, cmd.Start())
	started := make(chan string, 1)
	var log strings.Builder
	go func() {
		s := bufio.NewScanner(stderr)
		sent := false
		for s.Scan() {
			log.WriteString(s.Text() + "\n")
			if !sent && strings.Contains(s.Text(), "symbolon-desktop: no logind session") {
				started <- log.String()
				sent = true
			}
		}
		close(started)
	}()
	var out string
	select {
	case l, ok := <-started:
		if !ok {
			_ = cmd.Wait()
			t.Fatalf("the shipped app ended during its start:\n%s", log.String())
		}
		out = l
	case <-ctx.Done():
		t.Fatal("the shipped app did not start")
	}
	for _, bad := range []string{"no Secret Service", "no browser extension channel", "no SSH agent", "no system bus"} {
		if strings.Contains(out, bad) {
			t.Fatalf("the shipped app reports %q:\n%s", bad, out)
		}
	}
	sock := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "app", appID, "symbolon-browser", "browser.sock")
	if fi, err := os.Lstat(sock); err != nil || fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("browser socket of the shipped app %s: %v", sock, err)
	}
	must(t, exec.CommandContext(ctx, "flatpak", "kill", appID).Run())
	_ = cmd.Wait() // killed
	for range started {
	}
}

// server starts the API server over TLS against a fresh database (as server/internal/e2e does) and returns it with
// a single-use invite issued as symbolon-admin does.
func server(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	db := testdb.New(t)
	ctx := context.Background()
	st, err := store.Open(ctx, db.AppURL, false)
	must(t, err)
	t.Cleanup(st.Close)
	wa, err := auth.NewWebAuthn(auth.DefaultRPID, []string{auth.DefaultOrigin}, nil)
	must(t, err)
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tlogOrigin, err := tlog.Origin(srv.URL, 1)
	must(t, err)
	srv.Config.Handler = auth.Middleware(st, time.Now, api.NewHandler(api.Config{Store: st, WebAuthn: wa,
		Origin: srv.URL, Log: translog.New(translog.Config{Store: st, Origin: tlogOrigin})}))
	token, _ := auth.NewToken()
	_, err = db.Admin.Exec(ctx, "insert into app.invites (token_hash, expires_at) values ($1, now() + interval '1 hour')",
		auth.InviteHash(token))
	must(t, err)
	return srv, token
}

// drive is the driver inside the sandbox: the desktop app's backend wired as desktop/main.go wires it, driven
// through its bindings as the UI drives them. It reports to the host on stdout and ends when its stdin closes.
func drive(t *testing.T) {
	inSandbox(t, appID)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// D-Bus through the sandbox's proxy: the granted names answer, the others are hidden.
	session, system := os.Getenv("DBUS_SESSION_BUS_ADDRESS"), os.Getenv("DBUS_SYSTEM_BUS_ADDRESS")
	for bus, name := range map[string]string{session: sessionAllowed, system: systemAllowed} {
		if err := secretbustest.Ping(ctx, bus, name); err != nil {
			t.Fatalf("%s is not reachable from the sandbox: %v", name, err)
		}
	}
	for bus, names := range map[string][]string{session: sessionForbidden, system: systemForbidden} {
		for _, n := range names {
			if err := secretbustest.Ping(ctx, bus, n); secretbustest.ErrorName(err) != refused {
				t.Fatalf("%s from the sandbox: %v, want %s", n, err, refused)
			}
		}
	}

	api, err := secretbus.NewSecretService()
	must(t, err)
	sock, err := agentsock.Path(os.Getenv, "linux")
	must(t, err)
	attention := make(chan bool, 16)
	app := vaultapp.New(vaultapp.Config{Dir: filepath.Join(os.Getenv("XDG_DATA_HOME"), "symbolon-desktop"),
		Store: keystore.SecretService{API: api}, Net: vaultapp.NewClientConnector(nil), OnLock: func(string) {},
		Platform: "linux", AgentSocket: sock, OnSSH: func(a bool) { attention <- a }})
	b := vaultapp.NewBindings(app)

	// Enrolment: a new account with the operator's invite (05 §1), through the sandbox's network.
	sheet, err := b.StartAccount(vaultapp.AccountRequest{Server: os.Getenv(envServer), Handle: handle,
		DeviceName: "Flatpak", Invite: os.Getenv(envInvite)})
	must(t, err)
	res, err := b.ConfirmAccount(sheet.Codes[0])
	must(t, err)
	if !res.Stored {
		t.Fatalf("account not created: %+v", res)
	}
	// Lock and unlock: the platform secret comes back from the Secret Service.
	must(t, b.Lock())
	must(t, b.Unlock())

	ov, err := b.GetOverview()
	must(t, err)
	vault := ""
	for _, v := range ov.Vaults {
		if v.Section == "personal" {
			vault = v.ID
		}
	}
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	pemKey, pubKey := k.MarshalOpenSSH("", nil), k.AuthorizedKey("flatpak@example.org")
	id, err := b.CreateItem(vault, vaultapp.ItemDraft{Type: items.TypeSSHKey, Title: "flatpak", Fields: []vaultapp.DraftField{
		{Kind: items.KindSSHPrivateKey, Value: &pemKey}, {Kind: items.KindSSHPublicKey, Value: &pubKey}}})
	must(t, err)
	must(t, b.SetSshKey(id, vaultapp.SSHKeySettings{Load: "always"}))
	st, err := b.GetSshAgent()
	must(t, err)
	if !st.Running || st.Socket == nil || *st.Socket != sock || st.LoadedKeys != 1 {
		t.Fatalf("agent %+v", st)
	}
	report(t, "ready", ready{Socket: sock, Fingerprint: k.Fingerprint(), PublicKey: pubKey})

	// The user: confirm every sign request once, until the host closes stdin.
	closed := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(closed) }()
	for {
		select {
		case a := <-attention:
			if !a {
				continue
			}
			c, err := b.GetSshConfirmation()
			must(t, err)
			if c == nil {
				continue
			}
			report(t, "confirm", c)
			must(t, b.AnswerSshConfirmation(c.ID, "once"))
		case <-closed:
			app.Shutdown()
			report(t, "done", nil)
			return
		case <-ctx.Done():
			t.Fatal("the host did not finish")
		}
	}
}

// inSandbox fails unless the driver runs in the Flatpak sandbox of id.
func inSandbox(t *testing.T, id string) {
	t.Helper()
	if os.Getenv("FLATPAK_ID") != id {
		t.Fatalf("not in the sandbox of %s: FLATPAK_ID=%q", id, os.Getenv("FLATPAK_ID"))
	}
	if _, err := os.Stat("/.flatpak-info"); err != nil {
		t.Fatalf("not in a Flatpak sandbox: %v", err)
	}
}

// report writes one event line for the host.
func report(t *testing.T, kind string, body any) {
	b, err := json.Marshal(body)
	must(t, err)
	fmt.Printf("%s%s %s\n", event, kind, b)
}

type driverEvent struct {
	kind string
	body []byte
}

// readEvents reads the driver's stdout: event lines go to the channel (closed at the end of the output), every
// line is kept for the failure message (output).
func readEvents(r io.Reader) (<-chan driverEvent, func() string) {
	ch := make(chan driverEvent, 16)
	var mu stdsync.Mutex
	var all strings.Builder
	go func() {
		defer close(ch)
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 64*1024), 1<<20)
		for s.Scan() {
			line := s.Text()
			mu.Lock()
			all.WriteString(line + "\n")
			mu.Unlock()
			if rest, ok := strings.CutPrefix(line, event); ok {
				kind, body, _ := strings.Cut(rest, " ")
				ch <- driverEvent{kind: kind, body: []byte(body)}
			}
		}
	}()
	return ch, func() string {
		mu.Lock()
		defer mu.Unlock()
		return all.String()
	}
}

// sshString appends v as an SSH string (uint32 length, bytes).
func sshString(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

// readString reads an SSH string from b and returns it and the rest.
func readString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 || uint64(len(b)-4) < uint64(binary.BigEndian.Uint32(b)) {
		return nil, nil, errors.New("short SSH string")
	}
	n := binary.BigEndian.Uint32(b)
	return b[4 : 4+n], b[4+n:], nil
}

// loginData is the signed data of an SSH user authentication request (RFC 4252 §7) of user git with the key blob,
// as an SSH client sends it to its agent.
func loginData(blob []byte) []byte {
	alg, _, _ := readString(blob)
	b := sshString(nil, make([]byte, 32)) // session identifier
	b = append(b, 50)                     // SSH_MSG_USERAUTH_REQUEST
	b = sshString(b, []byte("git"))
	b = sshString(b, []byte("ssh-connection"))
	b = sshString(b, []byte("publickey"))
	b = append(b, 1)
	b = sshString(b, alg)
	return sshString(b, blob)
}

type signResult struct {
	sig []byte // the signature blob: algorithm and signature
	err error
}

// agentSign sends SSH_AGENTC_SIGN_REQUEST (draft-miller-ssh-agent §3.6) to the agent at sock and returns the
// signature of SSH_AGENT_SIGN_RESPONSE.
func agentSign(sock string, blob, data []byte) signResult {
	c, err := net.Dial("unix", sock)
	if err != nil {
		return signResult{err: err}
	}
	defer func() { _ = c.Close() }()
	body := binary.BigEndian.AppendUint32(sshString(sshString([]byte{13}, blob), data), 0)
	if _, err := c.Write(sshString(nil, body)); err != nil {
		return signResult{err: err}
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return signResult{err: err}
	}
	a := make([]byte, binary.BigEndian.Uint32(h[:]))
	if _, err := io.ReadFull(c, a); err != nil {
		return signResult{err: err}
	}
	if len(a) == 0 || a[0] != 14 {
		return signResult{err: fmt.Errorf("agent answer %v", a)}
	}
	sig, _, err := readString(a[1:])
	return signResult{sig: sig, err: err}
}

// verifyEd25519 checks an ssh-ed25519 signature blob over data with openssl against the key blob: the key goes
// into a SubjectPublicKeyInfo (RFC 8410), the signature into a file.
func verifyEd25519(ctx context.Context, dir string, blob, data, sig []byte) error {
	_, rest, err := readString(blob)
	if err != nil {
		return err
	}
	key, _, err := readString(rest)
	if err != nil {
		return err
	}
	alg, rest, err := readString(sig)
	if err != nil {
		return err
	}
	raw, _, err := readString(rest)
	if err != nil {
		return err
	}
	if string(alg) != "ssh-ed25519" || len(key) != 32 || len(raw) != 64 {
		return fmt.Errorf("signature %q with %d bytes for a key of %d bytes", alg, len(raw), len(key))
	}
	spki := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, key...)
	files := map[string][]byte{"key.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}),
		"data": data, "sig": raw}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return err
		}
	}
	out, err := exec.CommandContext(ctx, "openssl", "pkeyutl", "-verify", "-pubin", "-inkey",
		filepath.Join(dir, "key.pem"), "-rawin", "-in", filepath.Join(dir, "data"), "-sigfile",
		filepath.Join(dir, "sig")).CombinedOutput()
	if err != nil {
		return fmt.Errorf("openssl: %w\n%s", err, out)
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
