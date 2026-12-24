package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Security keys over CTAP2 (spec/05 §2.1, AP 2.3): 'passkey add' registers a PRF passkey authority on a FIDO2
// security key, 'passkey keys' lists the connected keys, 'unlock --key' joins a new device with such a key. The
// CTAP2 client is internal/ctap (pure Go, hidraw on Linux).

const passkeyUsage = "passkey add [--name NAME] | keys" //nolint:gosec // G101: a usage text

// passkeyConn registers passkeys through a session (*client.Session implements it, SK-4).
type passkeyConn interface {
	BeginWebAuthnRegistration(ctx context.Context, authority logs.ID) ([]byte, []byte, error)
	FinishWebAuthnRegistration(ctx context.Context, challengeID, attestation []byte) ([]byte, error)
}

// webauthnLogin is an open WebAuthn sign-in (SK-7, SV-3).
type webauthnLogin interface {
	Options() []byte
	Credentials() []client.WebAuthnCredential
	Finish(ctx context.Context, assertion []byte) (Conn, []byte, error)
}

// webauthnConnector starts WebAuthn sign-ins (clientConnector implements it).
type webauthnConnector interface {
	BeginWebAuthnLogin(ctx context.Context, server string, account logs.ID) (webauthnLogin, error)
}

// BeginWebAuthnLogin starts a WebAuthn sign-in; core/client checks that the challenge binds the session key.
func (c clientConnector) BeginWebAuthnLogin(ctx context.Context, server string, account logs.ID) (webauthnLogin,
	error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	l, err := cl.BeginWebAuthnLogin(ctx, account)
	if err != nil {
		return nil, err
	}
	return clientLogin{l}, nil
}

type clientLogin struct{ l *client.WebAuthnLogin }

func (c clientLogin) Options() []byte                          { return c.l.Options }
func (c clientLogin) Credentials() []client.WebAuthnCredential { return c.l.Credentials }

func (c clientLogin) Finish(ctx context.Context, assertion []byte) (Conn, []byte, error) {
	s, id, err := c.l.Finish(ctx, assertion)
	if err != nil {
		return nil, nil, err
	}
	return clientConn{s}, id, nil
}

// rpidFlag defines --rp-id: the account's passkey RP ID (spec/02 §13 RI-2, RI-3), default rpid.Default. It comes from
// the user, never from the server.
func rpidFlag(fs *flag.FlagSet, what string) *string {
	return fs.String("rp-id", rpid.Default, what+" (the domain its passkeys belong to; must equal the server's "+
		"SYMBOLON_RP_ID)")
}

// serverRPID compares the RP ID the server reports with own, the RP ID of the account, before an account is created
// or joined (02 RI-8): a mismatch stops with both values, so that a typo in --rp-id (or a server configured for
// another RP ID) shows before the RP ID is pinned for the account's lifetime. The server's value is never adopted
// (RI-2). A server too old to report it is noted and not compared.
func serverRPID(ctx context.Context, e *env, anon Anon, own string) error {
	served, err := anon.RelyingParty(ctx)
	if errors.Is(err, client.ErrUnimplemented) {
		fmtNotice(e, "the server does not report its RP ID (an older version); "+own+" was not compared with it")
		return nil
	}
	if err != nil {
		return err
	}
	if err := rpid.MatchServer(own, served); err != nil {
		return fmt.Errorf("%w (check --rp-id: the RP ID is fixed for the account's lifetime, 02 RI-2; the server's is "+
			"SYMBOLON_RP_ID)", err)
	}
	return nil
}

// relyingParty checks an RP ID given with --rp-id (RI-1).
func relyingParty(id string) (ctap.RP, error) {
	rp, err := ctap.NewRP(id)
	if err != nil {
		return ctap.RP{}, usageErr("--rp-id must be a lowercase host name with at least two labels, e.g. " +
			"passkey.example.org")
	}
	return rp, nil
}

// printRPID shows the RP ID the account's passkeys belong to (RI-4).
func printRPID(e *env, id string) {
	fmt.Fprintf(e.stdout, "Passkey RP ID: %s\n", id)
}

// keyPrompt asks for the security key's PIN without echo and for the touch (SK-6).
type keyPrompt struct{ e *env }

func (p keyPrompt) PIN(retries int) ([]byte, error) {
	q := "PIN of the security key: "
	if retries >= 0 {
		q = "PIN of the security key (" + strconv.Itoa(retries) + " attempts left): "
	}
	pin, err := p.e.secret(q)
	if err != nil {
		return nil, err
	}
	return []byte(pin), nil
}

func (p keyPrompt) Touch() { fmt.Fprintln(p.e.stderr, "Touch the security key.") }

// securityKeys opens the connected security keys (SK-2); none is an error with a hint (SK-10).
func securityKeys(ctx context.Context, e *env) ([]*ctap.Authenticator, error) {
	open := e.fido
	if open == nil {
		open = hidraw.System
	}
	auths, err := ctap.OpenAll(ctx, open)
	if errors.Is(err, ctap.ErrNoDevice) {
		return nil, cliError("no FIDO2 security key found: connect one (USB); on Linux the user needs access to " +
			"/dev/hidraw* (docs/cli.md)")
	}
	return auths, err
}

func cmdPasskey(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr("%s", passkeyUsage)
	}
	switch args[0] {
	case "add":
		return passkeyAdd(ctx, e, args[1:])
	case "keys":
		return passkeyKeys(ctx, e, args[1:])
	}
	return usageErr("%s", passkeyUsage)
}

// passkeyAdd registers a PRF passkey authority on a security key (05 SK-4).
func passkeyAdd(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "passkey add", "[--name NAME]")
	name := fs.String("name", "security key", "name of the passkey (shown in 'symbolon devices')")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("passkey add takes no arguments")
	}
	n := norm.NFC.String(*name)
	if n == "" {
		return usageErr("--name must not be empty")
	}
	if len(n) > account.MaxName {
		return usageErr("--name is longer than %d bytes", account.MaxName)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	pc, ok := x.conn.(passkeyConn)
	if !ok {
		return cliError("this server connection cannot register passkeys")
	}
	auths, err := securityKeys(ctx, e)
	if err != nil {
		return err
	}
	defer ctap.CloseAll(auths)
	if len(auths) != 1 {
		return cliError("connect only the security key you want to register")
	}
	rp, err := ctap.NewRP(x.eng.RPID())
	invariant(err) // checked when the state was decoded or created
	authority := logs.NewID()
	cid, opts, err := pc.BeginWebAuthnRegistration(ctx, authority)
	if err != nil {
		return err
	}
	co, err := ctap.ParseCreationOptions(opts, rp)
	if err != nil {
		return err
	}
	salt := crypto.PRFSalt(account.PRFInput(x.d.Log().Account(), authority))
	fmt.Fprintf(e.stderr, "Registering a passkey for %s on the security key: you will touch it twice.\n", rp.ID())
	reg, prf, err := ctap.Enroll(ctx, auths, rp, co, salt[:], keyPrompt{e})
	if err != nil {
		return err
	}
	defer prf.Wipe()
	stored, err := pc.FinishWebAuthnRegistration(ctx, cid, reg.Response)
	if err != nil {
		return err
	}
	if !bytes.Equal(stored, reg.CredentialID) {
		return errors.Join(cliError("the server stored another credential than the security key created"),
			x.conn.RevokeAuthority(ctx, authority))
	}
	out, err := x.d.AddPasskey(prf, authority, reg.CredentialID, reg.BackupEligible, n)
	if err != nil {
		// Nothing was appended: remove the credential at the server again (SK-4 step 5).
		return errors.Join(err, x.conn.RevokeAuthority(ctx, authority))
	}
	if err := x.publish(ctx, out); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Passkey %s (%q) added for RP ID %s. A new device unlocks with 'symbolon unlock --key'.\n",
		shortID(authority), n, rp.ID())
	return nil
}

// passkeyKeys lists the connected security keys and whether they fit (hmac-secret, user verification).
func passkeyKeys(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "passkey keys", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("passkey keys takes no arguments")
	}
	auths, err := securityKeys(ctx, e)
	if err != nil {
		return err
	}
	defer ctap.CloseAll(auths)
	for i, a := range auths {
		info := a.Info()
		uv := "none (set a PIN first)"
		if info.PINSet() {
			uv = "PIN"
		}
		if info.BuiltInUV() {
			uv = "built-in"
		}
		fit := "usable"
		if !info.HMACSecret() {
			fit = "NOT usable: no hmac-secret"
		}
		fmt.Fprintf(e.stdout, "%d  %s  user verification: %s  %s\n", i+1, strings.Join(info.Versions, ","), uv, fit)
	}
	return nil
}

// cmdUnlock joins this device with a security key (05 §2, SK-7): WebAuthn sign-in with the key's assertion, the
// passkey authority from its hmac-secret output, an unconfirmed device signed by it.
func cmdUnlock(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "unlock", "--key --server URL --account HANDLE [--name DEVICE] [--rp-id RPID] [--key-store file|secret-service|tpm2]")
	key := fs.Bool("key", false, "unlock with a FIDO2 security key registered by 'symbolon passkey add'")
	server := fs.String("server", "", "server origin")
	handle := fs.String("account", "", "account handle")
	name := fs.String("name", "cli", "name of this device")
	rpID := rpidFlag(fs, "RP ID of the account")
	store := keyStoreFlag(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("unlock takes no arguments")
	}
	if !*key {
		return usageErr("unlock needs --key (a security key with hmac-secret); without one, pair this device")
	}
	if *server == "" || *handle == "" {
		return usageErr("unlock needs --server and --account")
	}
	if err := checkKeyStore(*store); err != nil {
		return err
	}
	rp, err := relyingParty(*rpID)
	if err != nil {
		return err
	}
	h, err := homeDir(e)
	if err != nil {
		return err
	}
	if err := h.requireEmpty(); err != nil {
		return err
	}
	wc, ok := e.net.(webauthnConnector)
	if !ok {
		return cliError("this server connection cannot sign in with a security key")
	}
	acct, err := e.net.Resolve(ctx, *server, *handle)
	if err != nil {
		return err
	}
	auths, err := securityKeys(ctx, e)
	if err != nil {
		return err
	}
	defer ctap.CloseAll(auths)
	login, err := wc.BeginWebAuthnLogin(ctx, *server, acct)
	if err != nil {
		return err
	}
	ro, err := ctap.ParseRequestOptions(login.Options(), rp)
	if err != nil {
		return err
	}
	salts, authorities := passkeySalts(acct, ro.Allow, login.Credentials())
	if len(salts) == 0 {
		return cliError("the account has no passkey with PRF; pair this device instead")
	}
	fmt.Fprintf(e.stderr, "Signing in with the security key (RP ID %s).\n", rp.ID())
	as, err := ctap.SignIn(ctx, auths, rp, ro.Challenge, salts, keyPrompt{e})
	if err != nil {
		return err
	}
	defer as.PRF.Wipe()
	conn, used, err := login.Finish(ctx, as.Response)
	if err != nil {
		return err
	}
	if !bytes.Equal(used, as.CredentialID) {
		return fmt.Errorf("%w: the server signed in another credential", logs.ErrBinding)
	}
	authority := authorities[string(used)]
	served, l, err := servedLog(ctx, conn, acct)
	if err != nil {
		return err
	}
	a, err := listedPasskey(l, authority, used)
	if err != nil {
		return err
	}
	kid := a.Kid()
	raw, err := conn.GetEnvelopes(ctx, kid[:], 0)
	if err != nil {
		return err
	}
	envs := devicelayer.RecoveryEnvelopes(l, raw)
	fmt.Fprintf(e.stdout, "Account fingerprint: %s\n", crypto.Fingerprint(l.GenesisKid()))
	t := joinTarget{server: *server, handle: *handle, name: *name, account: acct, rpid: rp.ID(), store: *store}
	return joinWithKey(ctx, e, h, t, conn, func(o account.Options) (*account.Device, *account.Output, error) {
		return account.UnlockWithPasskey(acct, account.PasskeyUnlock{Served: served, Envelopes: envs,
			Authority: authority, PRF: as.PRF}, o)
	})
}

// passkeySalts returns the hmac-secret salt (PK-2) of every allowed credential the server lists with an authority
// id, and that authority id. Login-only credentials and credentials outside the allow list are left out.
func passkeySalts(acct logs.ID, allow [][]byte, creds []client.WebAuthnCredential) (map[string][]byte,
	map[string]logs.ID) {
	allowed := map[string]bool{}
	for _, id := range allow {
		allowed[string(id)] = true
	}
	salts, authorities := map[string][]byte{}, map[string]logs.ID{}
	for _, c := range creds {
		if c.Authority == nil {
			continue
		}
		if !allowed[string(c.ID)] {
			continue
		}
		s := crypto.PRFSalt(account.PRFInput(acct, *c.Authority))
		salts[string(c.ID)], authorities[string(c.ID)] = s[:], *c.Authority
	}
	return salts, authorities
}

// servedLog fetches and validates the account log through a session.
func servedLog(ctx context.Context, t sync.Transport, acct logs.ID) ([]*logs.Entry, *logs.AccountLog, error) {
	raw, err := t.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	if err != nil {
		return nil, nil, err
	}
	served, err := logs.DecodeEntries(raw)
	if err != nil {
		return nil, nil, err
	}
	l, err := logs.ReplayAccount(acct, served)
	if err != nil {
		return nil, nil, err
	}
	return served, l, nil
}

// listedPasskey requires an active passkey authority with that id whose credential is the one used (LC-2); the
// server's mapping is only a claim.
func listedPasskey(l *logs.AccountLog, authority logs.ID, credential []byte) (*logs.Authority, error) {
	a, ok := l.Authority(authority)
	if !ok {
		return nil, fmt.Errorf("%w: the account log does not list this security key (LC-2)", logs.ErrBinding)
	}
	if a.Kind != logs.AuthorityPasskey {
		return nil, fmt.Errorf("%w: the authority of this security key is no passkey", logs.ErrBinding)
	}
	if a.Removed {
		return nil, fmt.Errorf("%w: the passkey of this security key was removed", logs.ErrBinding)
	}
	if !bytes.Equal(a.CredentialID, credential) {
		return nil, fmt.Errorf("%w: the account log lists another credential for this passkey (LC-2)",
			logs.ErrBinding)
	}
	return a, nil
}

// joinWithKey creates a device in the empty data directory h with join (a PRF passkey, 05 §2) over the session the
// security key signed in (SV-3): the add-authority entry and its envelope are published and the device is saved,
// unconfirmed.
func joinWithKey(ctx context.Context, e *env, h *home, t joinTarget, conn Conn,
	join func(account.Options) (*account.Device, *account.Output, error)) error {
	ps, ref, err := newPlatformSecret(ctx, e, h, t.keyStore())
	if err != nil {
		return err
	}
	d, out, err := join(options(ps, ref.storage(), norm.NFC.String(t.name), e.clock))
	if err != nil {
		return err
	}
	if err := e.setUp(ctx, h); err != nil {
		return err
	}
	k := kek(ps, d.Authority())
	x := &device{e: e, h: h, f: &deviceFile{V: deviceVersion, Server: t.server, Handle: t.handle, Account: t.account,
		Name: norm.NFC.String(t.name), Authority: d.Authority(), KeyStore: ref.store, StoreID: ref.id}, kek: k, d: d,
		conn: conn, rpid: t.rpid}
	x.sk, x.f.StateKey, err = sync.NewStateKey(k, d.Authority())
	invariant(err) // KEK_dev is 32 bytes (kek)
	if err := x.openEngine(sync.StoredNew); err != nil {
		return err
	}
	if err := x.eng.Publish(ctx, out); err != nil {
		return err
	}
	if err := x.save(); err != nil {
		return err
	}
	if err := x.refresh(ctx); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Unlocked with the security key. This device: %s, UNCONFIRMED (read-only until confirmed).\n",
		shortID(d.Authority()))
	fmt.Fprintln(e.stdout, "Confirm it: run 'symbolon confirm' here and 'symbolon confirm --accept' on another device,")
	fmt.Fprintln(e.stdout, "or 'symbolon confirm --history' if you have no other device.")
	return nil
}
