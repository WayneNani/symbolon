package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// cmdMachine dispatches machine init|approve|accept|status (05 §10).
func cmdMachine(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr("machine init|approve|accept|status")
	}
	switch args[0] {
	case "init":
		return machineInit(ctx, e, args[1:])
	case "approve":
		return machineApprove(ctx, e, args[1:])
	case "accept":
		return machineAccept(ctx, e, args[1:])
	case "status":
		if _, err := parse(flags(e, "machine status", ""), args[1:]); err != nil {
			return err
		}
		h, err := homeDir(e)
		if err != nil {
			return err
		}
		return machineStatus(ctx, e, h)
	}
	return usageErr("machine init|approve|accept|status")
}

// parseTTL parses a TTL such as 72h, 90m or 30d (days are not part of time.ParseDuration).
func parseTTL(s string) (uint64, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		s = d + "h"
		dur, err := time.ParseDuration(s)
		if err != nil {
			return 0, usageErr("invalid --ttl %q", s)
		}
		return uint64(dur.Seconds()) * 24, nil
	}
	dur, err := time.ParseDuration(s)
	if err != nil || dur < time.Second {
		return 0, usageErr("invalid --ttl %q (e.g. 72h, 30d)", s)
	}
	return uint64(dur.Seconds()), nil
}

// approval is the admin's answer to a machine request: the vault it was granted (a hint only, MA-2).
type approval struct {
	Vault logs.ID `cbor:"vault"`
}

// machineInit creates a machine identity (MK-1) with the vault owner's fingerprint as trust anchor (MS-1): it
// sends its request to the owner account, prints the machine fingerprint for the admin's comparison (MK-2), waits
// for the approval and then signs in, pins the owner's account log and stores the machine (05 §10 steps 1, 3).
func machineInit(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "machine init", "--server URL --account HANDLE|ID --trust FINGERPRINT [--name NAME] [--ttl 72h]")
	server := fs.String("server", "", "server origin")
	acct := fs.String("account", "", "the vault owner's account handle or id (symbolon status on the owner's device)")
	trust := fs.String("trust", "", "the owner's account fingerprint (28 characters, symbolon status)")
	name := fs.String("name", "machine", "name of this machine (e.g. web-01)")
	ttlFlag := fs.String("ttl", "72h", "cache lifetime when the server is unreachable (at most 30d)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *server == "" || *acct == "" || *trust == "" {
		return usageErr("machine init needs --server, --account and --trust")
	}
	ttl, err := parseTTL(*ttlFlag)
	if err != nil {
		return err
	}
	if err := machine.CheckName(*name); err != nil {
		return usageErr("invalid machine name %q", *name)
	}
	if _, err := machine.NormalizeFingerprint(*trust); err != nil {
		return usageErr("invalid --trust fingerprint")
	}
	h, err := homeDir(e)
	if err != nil {
		return err
	}
	if err := h.requireEmpty(); err != nil {
		return err
	}
	id, err := accountID(ctx, e, *server, *acct)
	if err != nil {
		return err
	}
	ps, err := h.platformSecret()
	if err != nil {
		return err
	}
	prep, err := machine.Prepare(ps)
	invariant(err) // the platform secret is 32 bytes (platformSecret)
	req, err := prep.Request(*name)
	invariant(err) // the name passed machine.CheckName above
	anon, err := e.net.Anonymous(ctx, *server)
	if err != nil {
		return err
	}
	poll, err := anon.CreateMachineRequest(ctx, id, req.Machine, []byte(req.Encode()))
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Machine fingerprint: %s\n", prep.Identity().Fingerprint())
	fmt.Fprintf(e.stdout, "On a device of the owner run 'symbolon machine approve --vault <vault> %s' and compare the\n", *name)
	fmt.Fprintln(e.stdout, "fingerprint above. Waiting for the approval...")
	var answer []byte
	err = waitFor(ctx, e, rendezvousTimeout, func() (bool, error) {
		ready, b, err := anon.TakeMachineResponse(ctx, req.Machine, poll)
		answer = b
		return ready, err
	})
	if err != nil {
		return err
	}
	m, err := machine.Init(ctx, machine.InitParams{Store: h.machineStore(), Prepared: prep, Server: *server, Account: id,
		Trust: *trust, TTL: ttl, Now: e.clock,
		Dial: func(mi *machine.Identity) (sync.Transport, error) { return e.net.DialMachine(ctx, *server, id, mi) }})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Approved. Machine %s pinned the owner's account.\n", shortID(m.Identity().ID()))
	var hint approval
	if cbor.Unmarshal(answer, &hint) == nil {
		fmt.Fprintf(e.stdout, "Granted vault (as the server says): %s. Accept it with:\n", hint.Vault)
		fmt.Fprintf(e.stdout, "  symbolon machine accept --name <local name> --vault %s\n", shortID(hint.Vault))
	}
	return nil
}

// accountID returns the account id of a 32-hex-digit id or a handle (resolved by the server; the trust anchor
// check of Init makes a wrong answer fail).
func accountID(ctx context.Context, e *env, server, s string) (logs.ID, error) {
	if id, err := parseID(s); err == nil {
		return id, nil
	}
	return e.net.Resolve(ctx, server, s)
}

// parseID parses a 16-byte id in hex.
func parseID(s string) (logs.ID, error) {
	var id logs.ID
	b := []byte(strings.TrimSpace(s))
	if len(b) != 2*logs.IDSize {
		return id, usageErr("an account id has 32 hex digits")
	}
	for i := range logs.IDSize {
		hi, ok1 := unhex(b[2*i])
		lo, ok2 := unhex(b[2*i+1])
		if !ok1 || !ok2 {
			return id, usageErr("an account id has 32 hex digits")
		}
		id[i] = hi<<4 | lo
	}
	return id, nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// machineApprove grants a machine read access to a secrets vault (05 §10 step 2, MA-1): a machine that waits in
// 'machine init' is found among the account's machine requests by name or id prefix, the user types the
// fingerprint the machine printed (MK-2), the device registers and pins the machine; a machine approved before is
// found by its pin and the bundle the server lists for it (no typing; a different kid is refused). Then the
// device appends the grant (role read, full machine bundle, VL-3), grants server-side access, stores the TK
// envelope for the machine and answers the request.
func machineApprove(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "machine approve", "--vault <vault> [<machine name | id prefix>]")
	vault := fs.String("vault", "", "secrets vault the machine may read")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *vault == "" || *vault == personalArg || len(pos) > 1 {
		return usageErr("machine approve --vault <secrets vault> [<machine name | id prefix>]")
	}
	which := ""
	if len(pos) == 1 {
		which = pos[0]
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	v, err := x.resolveVault(*vault)
	if err != nil {
		return err
	}
	req, pending, err := x.findMachine(ctx, which)
	if err != nil {
		return err
	}
	kid := req.Bundle.Kid()
	typed := crypto.Fingerprint(kid)
	if pin, pinned := x.eng.MachinePin(req.Machine); !pinned {
		fmt.Fprintf(e.stdout, "Machine %q (%s) asks for read access to %s.\n", req.Name, shortID(req.Machine), *vault)
		typed, err = e.line("Type the fingerprint that 'symbolon machine init' printed on the machine: ")
		if err != nil {
			return err
		}
		if err := machine.MatchFingerprint(typed, kid); err != nil {
			return err
		}
	} else if pin.Kid != kid {
		return fmt.Errorf("%w: machine %s presents another key than the one compared before; approve it as a new "+
			"machine", crypto.ErrKeyChanged, shortID(req.Machine))
	}
	if err := x.conn.RegisterMachine(ctx, req.Machine, req.Bundle); err != nil {
		return err
	}
	if err := x.eng.PinMachine(req.Machine, kid); err != nil {
		return err
	}
	vl := x.eng.VaultLog(v)
	if p, ok := vl.Principal(req.Machine); ok && p.RoleAt(vl.Head().Seq) != logs.RoleNone {
		return cliError("machine " + shortID(req.Machine) + " already reads " + *vault)
	}
	var tks []crypto.Secret
	for ep := uint64(0); ep <= vl.Epoch(); ep++ {
		tk, err := x.eng.Keys().TK(items.ID(v), ep)
		if err != nil {
			return err
		}
		tks = append(tks, tk)
	}
	entry, g, err := machine.Approve(machine.ApproveParams{Vault: vl, Name: *vault, Identity: x.d.Identity(),
		Signer: x.signer(), Request: req, Typed: typed, TKs: tks, Now: x.e.clock()})
	if err != nil {
		return err
	}
	if err := x.eng.AppendVault(ctx, v, []*logs.Entry{entry}); err != nil {
		return err
	}
	if err := x.conn.GrantMachine(ctx, v, req.Machine); err != nil {
		return err
	}
	if _, err := x.conn.PutMachineEnvelope(ctx, v, req.Machine, entry.Seq, g.Envelope); err != nil {
		return err
	}
	if pending {
		answer, _ := cbor.Marshal(approval{Vault: v}) // fixed types always encode
		if err := x.conn.CompleteMachineRequest(ctx, req.Machine, answer); err != nil {
			return err
		}
	}
	fmt.Fprintf(e.stdout, "Granted %s (%s) to machine %s. On the machine run:\n", *vault, shortID(v), shortID(req.Machine))
	fmt.Fprintf(e.stdout, "  symbolon machine accept --name %s --vault %s\n", *vault, shortID(v))
	return nil
}

// findMachine returns the machine to approve: an open request whose name or id prefix matches (pending), else a
// machine registered for the account that this user compared before (a pin) whose id prefix matches. A request
// that names another machine id than the one it is stored under is skipped.
func (x *device) findMachine(ctx context.Context, which string) (*machine.Request, bool, error) {
	reqs, err := x.conn.ListMachineRequests(ctx)
	if err != nil {
		return nil, false, err
	}
	var found []*machine.Request
	for _, r := range reqs {
		req, err := machine.DecodeRequest(string(r.Request))
		if err != nil {
			continue
		}
		if req.Machine != r.Machine { // the server filed the request under another machine id
			continue
		}
		if which == "" || which == req.Name || prefixOf(req.Machine, which) {
			found = append(found, req)
		}
	}
	switch {
	case len(found) == 1:
		return found[0], true, nil
	case len(found) > 1:
		return nil, false, usageErr("%d machines wait for approval; name one (machine name or id prefix)", len(found))
	case which == "":
		return nil, false, cliError("no machine waits for approval; run 'symbolon machine init' on the machine")
	}
	registered, err := x.conn.ListMachines(ctx)
	if err != nil {
		return nil, false, err
	}
	for _, m := range registered {
		if m.Revoked { // never approved again (05 §10)
			continue
		}
		if !prefixOf(m.Machine, which) {
			continue
		}
		if _, pinned := x.eng.MachinePin(m.Machine); pinned {
			return &machine.Request{Machine: m.Machine, Name: which, Bundle: m.Bundle}, false, nil
		}
	}
	return nil, false, cliError("no machine " + which + " waits for approval or was approved on this device")
}

// prefixOf reports whether s is a prefix (at least 4 hex digits) of the id.
func prefixOf(id logs.ID, s string) bool {
	return len(s) >= 4 && strings.HasPrefix(id.String(), strings.ToLower(s))
}

func openMachine(e *env, h *home) (*machine.Machine, error) {
	ps, err := h.platformSecret()
	if err != nil {
		return nil, err
	}
	return machine.Open(h.machineStore(), ps, e.clock)
}

// machineAccept accepts a vault granted to this machine under a local name (05 §10 step 4): it signs in, lists the
// granted vaults (choosing by --vault id prefix, or the only one not accepted yet), fetches its TK envelopes and
// lets core/machine check them against the vault log before the first fetch.
func machineAccept(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "machine accept", "--name NAME [--vault ID-PREFIX]")
	name := fs.String("name", "", "local name of the vault (symbolon://<name>/…, symbolon run --env <name>)")
	prefix := fs.String("vault", "", "id prefix of the granted vault (printed by 'machine approve')")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *name == "" || len(pos) != 0 {
		return usageErr("machine accept --name NAME [--vault ID-PREFIX]")
	}
	h, err := homeDir(e)
	if err != nil {
		return err
	}
	m, err := openMachine(e, h)
	if err != nil {
		return err
	}
	st := m.State()
	t, err := e.net.DialMachine(ctx, st.Server, st.Trust.Account.Account, m.Identity())
	if err != nil {
		return err
	}
	grants, err := t.Grants(ctx)
	if err != nil {
		return err
	}
	accepted := map[logs.ID]bool{}
	for _, g := range st.Grants {
		accepted[g.Vault] = true
	}
	var candidates []logs.ID
	for _, v := range grants {
		if *prefix != "" && !prefixOf(v, *prefix) {
			continue
		}
		if *prefix == "" && accepted[v] {
			continue
		}
		candidates = append(candidates, v)
	}
	if len(candidates) != 1 {
		return usageErr("%d granted vaults match; pass --vault with the id prefix that 'machine approve' printed",
			len(candidates))
	}
	v := candidates[0]
	envs, err := t.MachineEnvelopes(ctx, v)
	if err != nil {
		return err
	}
	r, err := m.AcceptFrom(ctx, t, *name, v, envs)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Vault %s (%s): %d secrets available.\n", *name, v, len(r.Entry.Secrets))
	return nil
}

// machineStatus shows a machine's identity, trust anchor, grants and cache.
func machineStatus(_ context.Context, e *env, h *home) error {
	m, err := openMachine(e, h)
	if err != nil {
		return err
	}
	st := m.State()
	fmt.Fprintf(e.stdout, "Machine:             %s\n", m.Identity().ID())
	fmt.Fprintf(e.stdout, "Machine fingerprint: %s\n", m.Identity().Fingerprint())
	fmt.Fprintf(e.stdout, "Server:              %s\n", st.Server)
	fmt.Fprintf(e.stdout, "Trusted owner:       %s (%s)\n", st.Trust.Account.Account,
		crypto.Fingerprint(st.Trust.Account.Genesis))
	fmt.Fprintf(e.stdout, "Cache TTL:           %s\n", time.Duration(st.TTL)*time.Second) //nolint:gosec // G115: ≤ 30 days
	cache := map[logs.ID]machine.CacheRef{}
	for _, c := range st.Cache {
		cache[c.Vault] = c
	}
	for _, g := range st.Grants {
		line := fmt.Sprintf("Vault %s (%s)", g.Name, g.Vault)
		if c, ok := cache[g.Vault]; ok {
			line += fmt.Sprintf(": cached %s, usable offline until %s", unix(c.Fetched), unix(c.Fetched+c.TTL))
		}
		fmt.Fprintln(e.stdout, line)
	}
	return nil
}
