package main

import (
	"context"
	"fmt"
	"strings"
	"time"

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

// machineInit creates a machine identity in this directory (MK-1) with the vault owner's fingerprint as trust anchor
// (MS-1) and prints the machine fingerprint and the request line for the admin (MK-2).
func machineInit(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "machine init", "--server URL --account ID --trust FINGERPRINT [--name NAME] [--ttl 72h]")
	server := fs.String("server", "", "server origin")
	acct := fs.String("account", "", "the vault owner's account id (symbolon status on the owner's device)")
	trust := fs.String("trust", "", "the owner's account fingerprint (28 characters, symbolon status)")
	name := fs.String("name", "machine", "name of this machine (e.g. web-01)")
	ttlFlag := fs.String("ttl", "72h", "cache lifetime when the server is unreachable (at most 30d)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *server == "" || *acct == "" || *trust == "" {
		return usageErr("machine init needs --server, --account and --trust")
	}
	id, err := parseID(*acct)
	if err != nil {
		return err
	}
	ttl, err := parseTTL(*ttlFlag)
	if err != nil {
		return err
	}
	if err := machine.CheckName(*name); err != nil {
		return usageErr("invalid machine name %q", *name)
	}
	h, err := homeDir(e)
	if err != nil {
		return err
	}
	if err := h.requireEmpty(); err != nil {
		return err
	}
	ps, err := h.platformSecret()
	if err != nil {
		return err
	}
	m, err := machine.Init(ctx, machine.InitParams{Store: h.machineStore(), Platform: ps, Server: *server, Account: id,
		Trust: *trust, TTL: ttl, Now: e.clock,
		Dial: func(mi *machine.Identity) (sync.Transport, error) { return e.net.DialMachine(ctx, *server, mi) }})
	if err != nil {
		return err
	}
	req, err := m.Request(*name)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Machine fingerprint: %s\n", m.Identity().Fingerprint())
	fmt.Fprintln(e.stdout, "Give this request to a vault admin, who runs 'symbolon machine approve --vault <vault>' and")
	fmt.Fprintln(e.stdout, "compares the fingerprint above:")
	fmt.Fprintln(e.stdout, req.Encode())
	return nil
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

// machineApprove grants a machine read access to a secrets vault (05 §10 step 2): the admin compares the
// fingerprint by typing it, the device appends the grant (role read, full machine bundle, VL-3) and prints the
// grant line for the machine.
func machineApprove(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "machine approve", "--vault <vault> [<request line> | -]")
	vault := fs.String("vault", "", "secrets vault the machine may read")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *vault == "" || *vault == personalArg || len(pos) > 1 {
		return usageErr("machine approve --vault <secrets vault> [<request line> | -]")
	}
	line := ""
	if len(pos) == 1 && pos[0] != "-" {
		line = pos[0]
	} else {
		line, err = e.line("Machine request (symbolon-machine:…): ")
		if err != nil {
			return err
		}
	}
	req, err := machine.DecodeRequest(line)
	if err != nil {
		return err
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
	fmt.Fprintf(e.stdout, "Machine %q (%s) asks for read access to %s.\n", req.Name, shortID(req.Machine), *vault)
	typed, err := e.line("Type the fingerprint that 'symbolon machine init' printed on the machine: ")
	if err != nil {
		return err
	}
	vl := x.eng.VaultLog(v)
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
	fmt.Fprintln(e.stdout, "Granted. On the machine run 'symbolon machine accept' with this line:")
	fmt.Fprintln(e.stdout, g.Encode())
	return nil
}

func openMachine(e *env, h *home) (*machine.Machine, error) {
	ps, err := h.platformSecret()
	if err != nil {
		return nil, err
	}
	return machine.Open(h.machineStore(), ps, e.clock)
}

// machineAccept stores a grant line on the machine and fetches the vault once (live).
func machineAccept(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "machine accept", "[<grant line> | -]")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usageErr("machine accept [<grant line> | -]")
	}
	line := ""
	if len(pos) == 1 && pos[0] != "-" {
		line = pos[0]
	} else {
		line, err = e.line("Grant (symbolon-grant:…): ")
		if err != nil {
			return err
		}
	}
	g, err := machine.DecodeGrant(line)
	if err != nil {
		return err
	}
	h, err := homeDir(e)
	if err != nil {
		return err
	}
	m, err := openMachine(e, h)
	if err != nil {
		return err
	}
	if err := m.Accept(g); err != nil {
		return err
	}
	src := &machineSource{e: e, m: m}
	list, err := src.secrets(ctx, g.Name)
	if err != nil {
		return fmt.Errorf("grant stored, but the first fetch failed: %w", err)
	}
	fmt.Fprintf(e.stdout, "Vault %s: %d secrets available.\n", g.Name, len(list))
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
