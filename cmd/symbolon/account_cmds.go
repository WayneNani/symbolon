package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// rendezvousTimeout is how long a device waits for the other device (PR-5: the code is discarded after 10 minutes).
const rendezvousTimeout = 10 * time.Minute

// cmdInit creates a new account on this device (05 §1): device authority, genesis, personal vault, a recovery-code
// set that the user must type back (CD-1…CD-4) before anything is stored, then the account on the server.
func cmdInit(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "init", "--server URL --handle NAME [--name DEVICE] [--rp-id RPID] [--key-store file|secret-service|tpm2]")
	server := fs.String("server", "", "server origin, e.g. https://vault.example.org")
	handle := fs.String("handle", "", "account handle (lowercase, 3–64 characters)")
	name := fs.String("name", "cli", "name of this device")
	rpID := rpidFlag(fs, "RP ID of the new account, fixed for its lifetime")
	store := keyStoreFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *server == "" || *handle == "" {
		return usageErr("init needs --server and --handle")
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
	anon, err := e.net.Anonymous(ctx, *server)
	if err != nil {
		return err
	}
	if err := serverRPID(ctx, anon, rp.ID()); err != nil {
		return err
	}
	invite, err := e.secret("Invite token (from the server operator): ")
	if err != nil {
		return err
	}
	ps, ref, err := newPlatformSecret(ctx, e, h, *store)
	if err != nil {
		return err
	}
	// The whole data directory before the account exists at the server: a directory that cannot be created must
	// not leave a server account without a device.
	if err := h.create(); err != nil {
		return err
	}
	d, out, err := account.Create(options(ps, ref.storage(), norm.NFC.String(*name), e.clock))
	if err != nil {
		return err
	}
	codes, rec, err := d.AddRecoveryCodes()
	invariant(err) // a new account's only device is confirmed and has no pending rotation
	l := d.Log()
	printSheet(e, codes, *server, *handle, l, rp.ID())
	if err := confirmCodes(e, codes); err != nil {
		return err
	}
	if err := e.setUp(ctx, h); err != nil {
		return err
	}
	conn, err := e.net.CreateAccount(ctx, *server, invite, *handle, out.Account[0], d.Keys())
	if err != nil {
		return err
	}
	x, err := newDevice(e, h, conn, d, &deviceFile{V: deviceVersion, Server: *server, Handle: *handle, Account: l.Account(),
		Name: norm.NFC.String(*name), KeyStore: ref.store, StoreID: ref.id}, kek(ps, d.Authority()), rp.ID())
	if err != nil {
		return err
	}
	// The genesis output first, then the codes: the codes stay pending until their own upload (05 §18).
	if err := x.publish(ctx, out); err != nil {
		return err
	}
	if err := x.publish(ctx, rec); err != nil {
		return err
	}
	if _, err := x.eng.LoadKeyring(ctx, d); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Account created. This device: %s.\n", shortID(d.Authority()))
	fmt.Fprintf(e.stdout, "Key storage: %s.\n", storageLine(registeredStorage(x.d.Log(), x.d.Authority()), x.f))
	return nil
}

// printSheet prints the recovery sheet (RC-K2): the codes, server, handle, account fingerprint and the RP ID, which a
// device that recovers with a code needs (05 §4).
func printSheet(e *env, codes []string, server, handle string, l *logs.AccountLog, rpID string) {
	fmt.Fprintln(e.stdout, "Recovery codes. Write them down or print them now; they are shown only once.")
	fmt.Fprintln(e.stdout, "Each code alone can take over the account: keep the sheet safe.")
	for i, c := range codes {
		fmt.Fprintf(e.stdout, "  %d. %s\n", i+1, c)
	}
	fmt.Fprintf(e.stdout, "Server: %s\nAccount: %s\nAccount fingerprint: %s\n", server, handle,
		crypto.Fingerprint(l.GenesisKid()))
	printRPID(e, rpID)
}

// cmdRecoveryCodes creates a new recovery-code set (05 §7, OI-75): the new codes replace the active ones, which are
// removed with a rotation of the account keys (AL-4; reason "scheduled"), and are revoked at the server (RV-5).
// Like at init the user must type one of the new codes back before anything is stored (CD-1…CD-4).
func cmdRecoveryCodes(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "recovery-codes", "new")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "new" {
		return usageErr("recovery-codes new")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	q := fmt.Sprintf("Create a new set of %d recovery codes? [y/N] ", account.RecoverySetSize)
	if n := x.activeCodes(); n > 0 {
		q = fmt.Sprintf("Create a new set of %d recovery codes? The %d active codes stop working and the account "+
			"keys rotate. [y/N] ", account.RecoverySetSize, n)
	}
	if !yes(e, q) {
		return sync.ErrDeclined
	}
	if err := x.d.CheckRecoveryCodes(x.eng.VaultLog(x.personal())); err != nil {
		return err
	}
	set := account.NewRecoverySet()
	defer set.Wipe()
	printSheet(e, set.Codes(), x.f.Server, x.f.Handle, x.d.Log(), x.eng.RPID())
	x.hold.reopen = true // the codes are signed below, whatever happened to the account while the user wrote them down
	if err := confirmCodes(e, set.Codes()); err != nil {
		return err // the new set exists nowhere
	}
	out, removed, err := x.d.ReplaceRecoveryCodesWith(set, x.eng.VaultLog(x.personal()))
	if err != nil {
		return err
	}
	if removed == nil {
		if err := x.publish(ctx, out); err != nil {
			return err
		}
		fmt.Fprintln(e.stdout, "New recovery codes stored.")
		return nil
	}
	x.ask()
	if err := x.rotatePublish(ctx, out, removed...); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "New recovery codes stored; the %d old codes were removed and the account keys rotated "+
		"(epoch %d).\n", len(removed), x.d.AKEpoch())
	return nil
}

// confirmCodes asks the user to type one of the recovery codes back (05 §1 step 4); three attempts.
func confirmCodes(e *env, codes []string) error {
	var want [][]byte
	for _, c := range codes {
		b, _ := crypto.ParseCode(c)
		want = append(want, b)
	}
	for range 3 {
		typed, err := e.secret("Type one of the codes to confirm that you saved them: ")
		if err != nil {
			return err
		}
		got, err := crypto.ParseCode(typed)
		if err != nil {
			fmt.Fprintf(e.stderr, "That is not a valid code (%s). Try again.\n", describe(err))
			continue
		}
		for _, w := range want {
			if subtle.ConstantTimeCompare(got, w) == 1 {
				return nil
			}
		}
		fmt.Fprintln(e.stderr, "That code is not one of the codes above. Try again.")
	}
	return cliError("recovery codes not confirmed; nothing was stored")
}

// newDevice stores the client state and then the record of a device that was just created or joined (a record without
// a state is a lost state, 07 CS-23); rp is the RP ID its new client state pins ("" for the default, or when a pairing
// handover brings it, HO-5). The caller holds the lock (env.setUp).
func newDevice(e *env, h *home, conn Conn, d *account.Device, f *deviceFile, k crypto.Secret, rp string) (*device,
	error) {
	sk, wrap, err := sync.NewStateKey(k, d.Authority())
	invariant(err) // KEK_dev is 32 bytes (kek)
	f.V, f.Authority, f.StateKey = deviceVersion, d.Authority(), wrap
	x := &device{e: e, h: h, f: f, kek: k, d: d, conn: conn, sk: sk, rpid: rp}
	if err := x.openEngine(sync.StoredNew); err != nil {
		return nil, err
	}
	if err := x.eng.Persist(); err != nil {
		return nil, err
	}
	return x, x.save()
}

// cmdPair pairs a new device (05 §3): without --accept on the new device (shows the code and waits), with
// --accept on an existing device (the user types the code).
func cmdPair(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "pair", "--server URL --account HANDLE [--name DEVICE] [--key-store file|secret-service|tpm2] | --accept")
	accept := fs.Bool("accept", false, "approve a new device on this (existing) device")
	server := fs.String("server", "", "server origin (new device)")
	handle := fs.String("account", "", "account handle (new device)")
	name := fs.String("name", "cli", "name of the new device")
	store := keyStoreFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *accept {
		return pairAccept(ctx, e)
	}
	if *server == "" || *handle == "" {
		return usageErr("pair needs --server and --account (or --accept on the existing device)")
	}
	if err := checkKeyStore(*store); err != nil {
		return err
	}
	h, err := homeDir(e)
	if err != nil {
		return err
	}
	if err := h.requireEmpty(); err != nil {
		return err
	}
	acct, err := e.net.Resolve(ctx, *server, *handle)
	if err != nil {
		return err
	}
	ps, ref, err := newPlatformSecret(ctx, e, h, *store)
	if err != nil {
		return err
	}
	n, err := account.StartPairing(acct, options(ps, ref.storage(), norm.NFC.String(*name), e.clock))
	if err != nil {
		return err
	}
	// The rendezvous is anonymous (05 §3, SV-7); the new device signs in with its own authority once the existing
	// device registered it (PR-5) and fetches the account log through that session (OI-33).
	anon, err := e.net.Anonymous(ctx, *server)
	if err != nil {
		return err
	}
	poll, err := sync.StartPairing(ctx, anon, n, acct)
	if errors.Is(err, sync.ErrNoPairingWindow) {
		return fmt.Errorf("%w: first run 'symbolon pair --accept' on a device that already belongs to the account "+
			"(it waits for the code), then run this command again within 10 minutes", err)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Pairing code: %s\n", n.Code())
	fmt.Fprintln(e.stdout, "Type this code on the device where 'symbolon pair --accept' is waiting.")
	fmt.Fprintln(e.stdout, "Only type codes that your own device shows: whoever has the code can pair a device (PR-6).")
	var resp account.PairingResponse
	err = waitFor(ctx, e, func() (bool, error) {
		var err error
		resp, err = sync.TakePairing(ctx, anon, n, poll)
		if errors.Is(err, sync.ErrNotReady) {
			return false, nil
		}
		return err == nil, err
	})
	if err != nil {
		return err
	}
	conn, err := e.net.SignIn(ctx, *server, acct, n.Authority(), n.Signer())
	if err != nil {
		return err
	}
	if err := e.setUp(ctx, h); err != nil {
		return err
	}
	d, handover, err := sync.FinishPairingAs(ctx, conn, n, acct, resp)
	if err != nil {
		return err
	}
	x, err := newDevice(e, h, conn, d, &deviceFile{V: deviceVersion, Server: *server, Handle: *handle, Account: acct,
		Name: norm.NFC.String(*name), KeyStore: ref.store, StoreID: ref.id}, kek(ps, d.Authority()), "")
	if err != nil {
		return err
	}
	// The handover is a lower bound for every log and head (HO-1): positions the server does not serve are a
	// rollback. It is merged after the keys are loaded (merging validates heads) and before any vault is synced: it
	// brings the org pins that org-owned vaults validate against (HO-3, PN-4).
	conflicts, err := x.layer().MergeHandover(ctx, handover)
	if err != nil {
		return err
	}
	reportConflicts(e, conflicts)
	if err := x.refresh(ctx); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Paired. This device: %s (confirmed).\n", shortID(d.Authority()))
	printRPID(e, x.eng.RPID()) // from the handover (HO-5)
	// The pairing is done and the account's RP ID came authenticated with it: a server configured for another one
	// is reported, not followed (02 RI-8).
	if err := serverRPID(ctx, anon, x.eng.RPID()); err != nil {
		fmtNotice(e, describe(err)+"; passkeys and security keys of this account do not work with this server "+
			"until it uses the account's RP ID")
	}
	return nil
}

// pairAccept is the existing device's side (05 §3 steps 3–4).
func pairAccept(ctx context.Context, e *env) error {
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	// The server accepts the new device's request only while this window is open (05 PR-11).
	if err := x.eng.OpenPairingWindow(ctx); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "Pairing window open for 10 minutes. On the new device run:")
	fmt.Fprintln(e.stdout, "  symbolon pair --server <url> --account <handle>")
	x.hold.reopen = true
	code, err := e.secret("Pairing code shown on the new device: ")
	x.hold.reopen = false // the question below comes in the middle of the engine's work
	if err != nil {
		return err
	}
	err = x.eng.ApprovePairing(ctx, x.d, code, func(r *account.PairingRequest) bool {
		return yes(e, fmt.Sprintf("Add device %q (key storage: %s) to the account? [y/N] ", r.Name, r.Storage))
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "Device added.")
	return x.save()
}

// yes asks a yes/no question; only "y" or "yes" is yes.
func yes(e *env, q string) bool { return agreed(e.line(q)) }

// cmdConfirm runs the head confirmation of a device that joined without pairing (05 §3.1, 07 §4): on the
// unconfirmed device it shows a code and waits; with --accept a confirmed device types the code; with --history the
// user confirms the full authority history when no other device exists (CF-5).
func cmdConfirm(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "confirm", "[--accept | --history]")
	accept := fs.Bool("accept", false, "confirm another device of the account on this (confirmed) device")
	history := fs.Bool("history", false, "confirm this device by recognising the complete authority history (CF-5)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	switch {
	case *accept:
		return confirmAccept(ctx, x)
	case *history:
		return confirmHistory(ctx, x)
	}
	if x.d.Status() == account.StatusConfirmed {
		fmt.Fprintln(e.stdout, "This device is already confirmed.")
		return x.completeRecovery(ctx)
	}
	s, err := x.d.StartConfirmation()
	invariant(err) // the device is unconfirmed (checked above)
	poll, err := sync.StartConfirmation(ctx, x.conn, s)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Confirmation code: %s\n", s.Code())
	fmt.Fprintln(e.stdout, "On another device of the account run 'symbolon confirm --accept' and type this code.")
	var conflicts []logs.ID
	x.hold.reopen = true
	err = waitFor(ctx, e, func() (bool, error) {
		if x.d.Status() == account.StatusConfirmed { // by another command, 'symbolon confirm --history'
			return true, nil
		}
		invariant(s.Continue(x.d)) // the same device, unconfirmed
		c, err := x.eng.FinishConfirmation(ctx, s, poll)
		if errors.Is(err, sync.ErrNotReady) {
			return false, nil
		}
		conflicts = c
		return err == nil, err
	})
	if err != nil {
		return err
	}
	reportConflicts(e, conflicts)
	if err := x.save(); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "This device is confirmed.")
	printRPID(e, x.eng.RPID()) // from the confirming device's handover (HO-5)
	return x.completeRecovery(ctx)
}

// confirmAccept is the confirming device's side (05 §3.1 steps 2–3).
func confirmAccept(ctx context.Context, x *device) error {
	if err := x.writable(); err != nil {
		return err
	}
	x.hold.reopen = true
	code, err := x.e.secret("Confirmation code shown on the other device: ")
	x.hold.reopen = false // the question below comes in the middle of the engine's work
	if err != nil {
		return err
	}
	err = x.eng.ApproveConfirmation(ctx, x.d, code, func(r *account.ConfirmRequest) bool {
		return yes(x.e, fmt.Sprintf("Confirm device %q (%s), added by %q (%s %s)? [y/N] ",
			x.authorityName(r.Device), shortID(r.Device.ID), x.authorityName(r.AddedBy), r.AddedBy.Kind,
			shortID(r.AddedBy.ID)))
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(x.e.stdout, "Device confirmed.")
	return nil
}

// confirmHistory confirms this device after the user recognised the complete authority history (CF-5).
func confirmHistory(ctx context.Context, x *device) error {
	if x.d.Status() == account.StatusConfirmed {
		fmt.Fprintln(x.e.stdout, "This device is already confirmed.")
		return x.completeRecovery(ctx)
	}
	x.rescan(ctx)
	if err := x.transparencyVerdict(); err != nil {
		return err
	}
	fmt.Fprintln(x.e.stdout, "Authority history of the account as the server presents it:")
	x.printAuthorities(true)
	fmt.Fprintln(x.e.stdout, "Removed authorities are marked REMOVED. Confirm only if you recognise every entry and")
	fmt.Fprintln(x.e.stdout, "still control the code or device you recovered with (residual risk, spec 05 CF-5).")
	a, err := x.e.line("Type 'I recognise this history' to confirm: ")
	if err != nil {
		return err
	}
	if strings.TrimSpace(a) != "I recognise this history" {
		return sync.ErrDeclined
	}
	invariant(x.d.ConfirmByHistory(x.d.Log().Head())) // the head shown is the log's head
	if err := x.eng.SetStatus(sync.StatusConfirmed); err != nil {
		return err
	}
	if err := x.save(); err != nil {
		return err
	}
	fmt.Fprintln(x.e.stdout, "This device is confirmed (by history).")
	return x.completeRecovery(ctx)
}

// completeRecovery finishes a recovery after confirmation (05 §4 step 9, UC-4): sync the org logs (the positions the
// re-anchoring compares with, AN-2), remove the used recovery code, rotate, revoke the code at the server (RV-5) and
// re-anchor. A revocation that fails is retried by every later run, also when the recovery state is gone.
func (x *device) completeRecovery(ctx context.Context) error {
	s := x.d.Saved()
	if s.Recovery == nil {
		return nil
	}
	used := *s.Recovery
	if err := x.syncOrgs(ctx); err != nil {
		return err
	}
	out, err := x.d.CompleteRecovery(x.eng.VaultLog(x.personal()))
	if err != nil {
		return err
	}
	if err := x.rotatePublish(ctx, out, used); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Recovery completed: the used code %s was removed and the account keys rotated.\n",
		shortID(used))
	if n := x.activeCodes(); n < 4 {
		fmt.Fprintf(x.e.stdout, "Only %d recovery codes remain; create a new set soon.\n", n)
	}
	return nil
}

// activeCodes counts the active recovery authorities.
func (x *device) activeCodes() int {
	n := 0
	for _, a := range x.d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery && !a.Removed {
			n++
		}
	}
	return n
}

// cmdRecover joins this device with a recovery code (05 §4 steps 1–7). The device is unconfirmed until head
// confirmation; the used code is removed afterwards (UC-4).
func cmdRecover(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "recover", "--server URL --account HANDLE [--name DEVICE] [--rp-id RPID] [--key-store file|secret-service|tpm2]")
	server := fs.String("server", "", "server origin")
	handle := fs.String("account", "", "account handle")
	name := fs.String("name", "cli", "name of this device")
	rpID := rpidFlag(fs, "RP ID of the account, as on the recovery sheet")
	store := keyStoreFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *server == "" || *handle == "" {
		return usageErr("recover needs --server and --account")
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
	anon, err := e.net.Anonymous(ctx, *server)
	if err != nil {
		return err
	}
	if err := serverRPID(ctx, anon, rp.ID()); err != nil {
		return err
	}
	mat, err := anon.FetchRecovery(ctx, *handle)
	if err != nil {
		return err
	}
	entries, err := logs.DecodeEntries(mat.Entries)
	if err != nil {
		return err
	}
	l, err := logs.ReplayAccount(mat.Account, entries)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Account fingerprint: %s\n", crypto.Fingerprint(l.GenesisKid()))
	if !yes(e, "Does it match the fingerprint on your recovery sheet? [y/N] ") {
		return sync.ErrDeclined
	}
	code, err := e.secret("Recovery code: ")
	if err != nil {
		return err
	}
	envs := devicelayer.RecoveryEnvelopes(l, mat.Envelopes)
	err = joinInto(ctx, e, h, joinTarget{server: *server, handle: *handle, name: *name, account: mat.Account, store: *store,
		rpid: rp.ID()},
		func(o account.Options) (*account.Device, *account.Output, error) {
			return account.Recover(mat.Account, account.RecoveryParams{Served: entries, Envelopes: envs, Code: code}, o)
		})
	if err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "Confirm it: run 'symbolon confirm' here and 'symbolon confirm --accept' on another device,")
	fmt.Fprintln(e.stdout, "or 'symbolon confirm --history' if you have no other device.")
	return nil
}

// joinTarget names the account a new device joins, the device record it gets and the RP ID its client state pins
// (07 RI-2: the user's input, until a confirmation handover brings the account's, HO-5).
type joinTarget struct {
	server, handle, name, rpid string
	account                    logs.ID
	store                      string // --key-store ("" is the file)
}

// keyStore returns the key store a join creates the platform secret in.
func (t joinTarget) keyStore() string {
	if t.store == "" {
		return keystore.KindFile
	}
	return t.store
}

// joinInto creates a device in the empty data directory h with join (a recovery code, 05 §4, or the emergency
// secret, 12 EA-25): the joining authority signs the session in and certifies it for the new device (05 §4 step
// 7), the add-authority entry and its envelope are published and the device is saved, unconfirmed.
func joinInto(ctx context.Context, e *env, h *home, t joinTarget,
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
	rid, _ := d.RecoveryAuthority()
	conn, err := e.net.SignIn(ctx, t.server, t.account, rid, d.RecoverySigner())
	if err != nil {
		return err
	}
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
	fmt.Fprintf(e.stdout, "Recovered. This device: %s, UNCONFIRMED (read-only until confirmed).\n", shortID(d.Authority()))
	printRPID(e, x.eng.RPID())
	return nil
}

const devicesUsage = "[list | rename <id> <name> | rm <id> | revoke <id>]"

// cmdDevices lists the account's authorities, renames one (05 SH-8a), removes one (05 §6: removal always rotates) or ends
// a sign-in at the server that the account log does not list (RV-8).
func cmdDevices(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "devices", devicesUsage)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	list := len(pos) == 0 || (len(pos) == 1 && pos[0] == "list")
	rename := len(pos) == 3 && pos[0] == "rename"
	if !list && !rename && (len(pos) != 2 || (pos[0] != "rm" && pos[0] != "revoke")) {
		return usageErr("devices %s", devicesUsage)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if list {
		x.printAuthorities(false)
		return nil
	}
	if err := x.writable(); err != nil {
		return err
	}
	if pos[0] == "revoke" {
		return x.revokeRegistration(ctx, pos[1])
	}
	a, err := x.findAuthority(pos[1])
	if err != nil {
		return err
	}
	if rename {
		return x.renameAuthority(ctx, a, pos[2])
	}
	if a.ID == x.d.Authority() {
		return cliError("this device cannot remove itself; remove it from another device")
	}
	if !yes(e, fmt.Sprintf("Remove %s %s (%s) and rotate the account keys? [y/N] ", a.Kind, x.bothNames(a),
		shortID(a.ID))) {
		return sync.ErrDeclined
	}
	out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, x.eng.VaultLog(x.personal()), a.ID)
	if err != nil {
		return err
	}
	x.ask()
	if err := x.rotatePublish(ctx, out, a.ID); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Removed %s and rotated the account keys (epoch %d).\n", shortID(a.ID), x.d.AKEpoch())
	return nil
}

// renameAuthority names an authority for all own devices. The name in the account log stays and is listed beside it.
func (x *device) renameAuthority(ctx context.Context, a *logs.Authority, name string) error {
	name, ok := devicelayer.AuthorityName(name)
	if !ok {
		return cliError(fmt.Sprintf("a name has 1 to %d bytes", account.MaxName))
	}
	if err := x.layer().RenameAuthority(ctx, a.ID, name); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Named %s %s.\n", shortID(a.ID), oneLine(name))
	return nil
}

// bothNames is the name an authority was added with, after the one the user gave it since: any own device can write that one
// (05 SH-8a).
func (x *device) bothNames(a *logs.Authority) string {
	name := oneLine(x.authorityName(a))
	names, _ := x.records(devicelayer.TagAuthority)
	if given, ok := devicelayer.NameOf(names, devicelayer.LabelAuthority, a.ID); ok {
		return fmt.Sprintf("%s (added as %q)", oneLine(given), name)
	}
	return name
}

// findAuthority finds an active authority by a unique id prefix.
func (x *device) findAuthority(prefix string) (*logs.Authority, error) {
	var found *logs.Authority
	for _, a := range x.d.Log().Authorities() {
		if a.Removed { // a removed authority is never a target
			continue
		}
		if !strings.HasPrefix(a.ID.String(), strings.ToLower(prefix)) {
			continue
		}
		if found != nil {
			return nil, usageErr("the id prefix %q is ambiguous", prefix)
		}
		found = a
	}
	if found == nil {
		return nil, cliError("no active authority with id " + prefix)
	}
	return found, nil
}

// authorityName decrypts an authority's name with the AK of the epoch it was added under (02 §3), older epochs
// through the ak-prev chain (Device.AKOf, OI-35). An epoch whose AK the device does not hold is shown as a
// placeholder.
func (x *device) authorityName(a *logs.Authority) string {
	l := x.d.Log()
	epoch := uint64(0)
	for _, ep := range l.Epochs() {
		if ep.Since <= a.Added {
			epoch = ep.Epoch
		}
	}
	ak, held := x.d.AKOf(epoch)
	if !held {
		return fmt.Sprintf("(name under key epoch %d)", epoch)
	}
	n, err := account.DecryptName(ak, l.Account(), a, epoch)
	if err != nil {
		return "(name does not open)"
	}
	return n
}

// printAuthorities prints every authority; with history also additions and removals with their positions.
func (x *device) printAuthorities(history bool) {
	unseen := map[logs.ID]bool{}
	for _, id := range x.eng.Unseen() {
		unseen[id] = true
	}
	for _, a := range x.d.Log().Authorities() {
		state := "active"
		if a.Removed {
			state = fmt.Sprintf("REMOVED at entry %d", a.RemovedAt)
		}
		line := fmt.Sprintf("%s  %-8s  %-28s  %s", shortID(a.ID), a.Kind, x.bothNames(a), state)
		if history {
			line += fmt.Sprintf(", added at entry %d by %s", a.Added, shortID(a.AddedBy))
		}
		if a.ID == x.d.Authority() {
			line += fmt.Sprintf("  (this device, %s)", x.d.Status())
		}
		if a.Kind == logs.AuthorityDevice && !a.Removed && unseen[a.ID] {
			line += "  [not seen for 7 days or never: the server may be withholding it]"
		}
		fmt.Fprintln(x.e.stdout, line)
	}
}

// cmdStatus syncs and shows the state of this device: sync positions, confirmation status and notices.
func cmdStatus(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "status", "[--new-state]")
	fresh := fs.Bool("new-state", false, "start over after the file sync/state of this device was lost (07 CS-23)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	h, err := homeDir(e)
	if err != nil {
		return err
	}
	kind, err := h.kind()
	if err != nil {
		return err
	}
	if kind == "machine" {
		return machineStatus(ctx, e, h)
	}
	if *fresh {
		if err := newState(ctx, e, h); err != nil {
			return err
		}
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	l := x.d.Log()
	st := x.eng.State()
	fmt.Fprintf(e.stdout, "Server:              %s\n", x.f.Server)
	fmt.Fprintf(e.stdout, "Account:             %s (%s)\n", x.f.Handle, l.Account())
	fmt.Fprintf(e.stdout, "Account fingerprint: %s\n", crypto.Fingerprint(l.GenesisKid()))
	fmt.Fprintf(e.stdout, "Passkey RP ID:       %s\n", x.eng.RPID())
	fmt.Fprintf(e.stdout, "This device:         %s %q, joined by %s, %s\n", shortID(x.d.Authority()), x.f.Name,
		x.d.Joined(), x.d.Status())
	if x.d.Status() != account.StatusConfirmed {
		fmt.Fprintln(e.stdout, "WARNING: unconfirmed device: read-only until 'symbolon confirm' (UC-2)")
	}
	fmt.Fprintf(e.stdout, "Key storage:         %s\n", storageLine(registeredStorage(x.d.Log(), x.d.Authority()), x.f))
	fmt.Fprintf(e.stdout, "Account log:         entry %d, key epoch %d\n", st.Logs.Account.Seq, l.Epoch().Epoch)
	fmt.Fprintf(e.stdout, "Recovery codes:      %d active\n", x.activeCodes())
	if x.d.Saved().Recovery != nil {
		fmt.Fprintln(e.stdout, "Recovery in progress: the used code is removed after confirmation")
	}
	// A forked account log never gets here: openDevice fails with the fork (sync.ErrFork, FR-4) and the device state
	// does not persist it.
	if l.PendingRotation() {
		fmt.Fprintln(e.stdout, "WARNING: a rotation is pending (AL-5)")
	}
	for _, hs := range st.Heads {
		fmt.Fprintf(e.stdout, "Vault %s: head %d\n", x.vaultName(hs.Vault), hs.Seq)
	}
	if line := x.waitingLine(ctx); line != "" {
		fmt.Fprintln(e.stdout, line)
	}
	for _, n := range append(x.notices, x.eng.Notices()...) {
		fmt.Fprintf(e.stdout, "Notice: account-log entry %d: %s by %s\n", n.Seq, n.Type, joinIDs(n.Signers))
	}
	for _, id := range x.eng.Unseen() {
		fmt.Fprintf(e.stdout, "Notice: device %s not seen for 7 days or never (XC-4)\n", shortID(id))
	}
	return nil
}

// newState starts a new client state for a device whose state file is gone (07 CS-23). What the lost state held is
// what protects a device from a server that shows it older data, so the user decides, and the device is unconfirmed
// afterwards: another device's confirmation brings the marks and pins back (07 §5), as after a recovery.
func newState(ctx context.Context, e *env, h *home) error {
	_, err := h.syncStore().Load(sync.StateFile)
	if err == nil {
		return usageErr("--new-state is for a device whose file sync/state is missing; this one has it")
	}
	if !errors.Is(err, sync.ErrNotFound) {
		return err
	}
	if !yes(e, "The local state of this device is missing. A restored copy of the file sync/state keeps everything "+
		"this device has verified; a new state takes over what the server serves now, without the contacts, orgs and "+
		"machines this device compared. Start a new state? [y/N] ") {
		return sync.ErrDeclined
	}
	x, err := openSession(ctx, e, anew)
	if err != nil {
		return err
	}
	e.unlock()
	fmt.Fprintf(e.stdout, "New state stored. Account fingerprint: %s\n", crypto.Fingerprint(x.d.Log().GenesisKid()))
	fmt.Fprintln(e.stdout, "Confirm this device again: run 'symbolon confirm' here and 'symbolon confirm --accept' on "+
		"another device,")
	fmt.Fprintln(e.stdout, "or 'symbolon confirm --history' if you have no other device.")
	return nil
}

func joinIDs(ids []logs.ID) string {
	var b bytes.Buffer
	for i, id := range ids {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(shortID(id))
	}
	return b.String()
}

// shortID returns the first 8 hex digits of an id.
func shortID(id logs.ID) string { return id.String()[:8] }
