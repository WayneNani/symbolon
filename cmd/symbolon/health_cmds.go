package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Password health (spec/10, docs/cli.md): `symbolon health` checks the passwords of every vault the device reads
// for weak, reused, exposed (Have I Been Pwned, k-anonymity) and old ones and hints at TOTP and passkeys;
// `symbolon health hibp on|off|status` switches the breach check on this device.

const healthUsage = "health [--no-network] [--json] | health hibp on|off|status"

// Exit codes of `symbolon health` (HE-34); the exports end with exitIncomplete as well if they left a vault out (complete).
const (
	exitProblems   exitCode = 3
	exitIncomplete exitCode = 4
)

func cmdHealth(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "health", "[--no-network] [--json] | hibp on|off|status")
	noNet := fs.Bool("no-network", false, "skip the breach check (Have I Been Pwned) for this run")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return healthReport(ctx, e, *noNet, *asJSON)
	}
	if pos[0] != "hibp" {
		return usageErr(healthUsage)
	}
	if len(pos) != 2 {
		return usageErr(healthUsage)
	}
	return healthSetting(ctx, e, pos[1])
}

// healthFile opens the health file of the device of this directory without the server: the device record names the
// holder and wraps K_state (07 §2.2).
func healthFile(ctx context.Context, e *env) (*home, *health.Cache, error) {
	h, err := homeDir(e)
	if err != nil {
		return nil, nil, err
	}
	f, err := h.loadDevice()
	if err != nil {
		return nil, nil, err
	}
	ps, err := loadPlatformSecret(ctx, e, h, f)
	if err != nil {
		return nil, nil, err
	}
	sk, err := sync.OpenStateKey(kek(ps, f.Authority), f.Authority, f.StateKey)
	if err != nil {
		return nil, nil, cliError("the state key does not open with this platform secret")
	}
	c, err := loadHealth(h, sk, f.Authority)
	return h, c, err
}

// loadHealth reads and opens the health file (HE-22); a missing file is an empty cache.
func loadHealth(h *home, sk []byte, holder logs.ID) (*health.Cache, error) {
	raw, err := h.syncStore().Load(health.CacheFile)
	if err != nil {
		if !errors.Is(err, sync.ErrNotFound) {
			return nil, err
		}
	}
	c, err := health.OpenCache(sk, items.ID(holder), raw)
	invariant(err) // K_state is 32 bytes
	return c, nil
}

// healthSetting switches the breach check on this device (HE-25).
func healthSetting(ctx context.Context, e *env, arg string) error {
	switch arg {
	case "on", "off", "status":
	default:
		return usageErr(healthUsage)
	}
	h, c, err := healthFile(ctx, e)
	if err != nil {
		return err
	}
	if arg != "status" {
		c.SetOff(arg == "off")
		if err := h.syncStore().Save(health.CacheFile, c.Seal(e.clock())); err != nil {
			return err
		}
	}
	state := "on"
	if c.Off() {
		state = "off"
	}
	fmt.Fprintf(e.stdout, "The breach check (Have I Been Pwned, k-anonymity) is %s on this device.\n", state)
	return nil
}

// healthInputs collects the items of every vault the device reads (HE-4): the personal vault, the secrets vaults of
// the directory and the shared vaults; the CLI's own directory records are left out.
func (x *device) healthInputs() ([]health.Input, error) {
	ids, err := x.everyVault("report")
	if err != nil {
		return nil, err
	}
	var in []health.Input
	for _, v := range ids {
		p, err := x.eng.HeldPolicy(v)
		if err != nil {
			continue // a vault this device may not use (13 PO-4…PO-6) is not analysed
		}
		noBreach := p != nil && !p.BreachCheck // 13 PO-2 breach_check
		es, err := x.entries(v)
		if err != nil {
			return nil, err
		}
		for _, en := range es {
			if devicelayer.IsRecord(en.plain) {
				continue
			}
			in = append(in, health.Input{Vault: items.ID(v), Item: items.ID(en.id), Plain: en.plain,
				NoBreachCheck: noBreach})
		}
	}
	return in, nil
}

func healthReport(ctx context.Context, e *env, noNet, asJSON bool) error {
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	in, err := x.healthInputs()
	if err != nil {
		return err
	}
	cache, err := loadHealth(x.h, x.sk, x.d.Authority())
	if err != nil {
		return err
	}
	opt := health.Options{Now: e.clock(), Fetcher: e.pwned, Cache: cache}
	opt.Sites, _ = health.Embedded() // a list that fails its pin gives no hints (HE-31)
	if noNet {
		opt.Fetcher = nil
	}
	r := health.Check(ctx, in, opt)
	switch r.Leak { //nolint:exhaustive // the cache changed only if the breach check ran
	case health.LeakChecked, health.LeakIncomplete:
		if err := x.h.syncStore().Save(health.CacheFile, cache.Seal(opt.Now)); err != nil {
			return err
		}
	}
	if asJSON {
		x.printHealthJSON(r)
	} else {
		x.printHealth(r)
	}
	if r.Problems() {
		return exitProblems
	}
	if r.Leak == health.LeakIncomplete {
		return exitIncomplete
	}
	return x.complete()
}

// itemName names an item of a report: vault, title and short id (the id tells untitled items apart).
func (x *device) itemName(ref health.Ref) string {
	return fmt.Sprintf("%s/%s (%s)", x.vaultName(logs.ID(ref.Vault)), oneLine(ref.Title), shortID(logs.ID(ref.Item)))
}

// leakLine describes the state of the breach check.
func leakLine(r *health.Report) string {
	switch r.Leak { //nolint:exhaustive // the code after the switch handles the other values
	case health.LeakChecked:
		return fmt.Sprintf("breach check: %d of %d passwords checked (Have I Been Pwned, k-anonymity)", r.Checked, r.Passwords)
	case health.LeakIncomplete:
		return fmt.Sprintf("breach check incomplete: %d of %d passwords checked (%s); the rest are not known to be safe",
			r.Checked, r.Passwords, describe(r.LeakErr))
	case health.LeakSkipped:
		return "breach check skipped (--no-network)"
	}
	return "breach check off on this device (symbolon health hibp on)"
}

func (x *device) printHealth(r *health.Report) {
	w := x.e.stdout
	fmt.Fprintf(w, "Checked %d passwords in %d items; %s.\n", r.Passwords, r.Items, leakLine(r))
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No problems found.")
		return
	}
	for _, f := range r.Findings {
		name := x.itemName(f.Ref)
		lines := []struct {
			on   bool
			kind string
			text string
		}{
			{f.Exposed > 0, "EXPOSED", fmt.Sprintf("seen %d times in breaches; change it", f.Exposed)},
			{f.Reused > 0, "REUSED", fmt.Sprintf("the same password is in %d items", f.Reused)},
			{f.Weak, "WEAK", fmt.Sprintf("estimated %d bits (weak below %d)", f.Bits, health.WeakBits)},
			{f.Old, "OLD", fmt.Sprintf("unchanged for %d days", f.AgeDays)},
			{f.TOTP, "TOTP", "the site offers TOTP; this item has none"},
			{f.Passkey, "PASSKEY", "the site offers passkeys; this item has none"},
			{f.OneWay, "ONE WAY", "every documented way to sign in is in one place"},
			{f.WeakWay, "WEAK WAY", "codes come by text message, call or email"},
		}
		for _, l := range lines {
			if l.on {
				fmt.Fprintf(w, "%-8s %s  %s\n", l.kind, name, l.text)
			}
		}
	}
	for i, g := range r.Groups {
		names := make([]string, 0, len(g))
		for _, ref := range g {
			names = append(names, x.itemName(ref))
		}
		fmt.Fprintf(w, "Reused password %d: %s\n", i+1, strings.Join(names, ", "))
	}
}

type healthJSON struct {
	Items     int             `json:"items"`
	Passwords int             `json:"passwords"`
	Leak      healthLeakJSON  `json:"breach_check"`
	Counts    map[string]int  `json:"counts"`
	Findings  []healthItem    `json:"findings"`
	Groups    [][]healthRefJS `json:"reused_groups"`
}

type healthLeakJSON struct {
	Status  string `json:"status"`
	Checked int    `json:"checked"`
	Error   string `json:"error,omitempty"`
}

type healthRefJS struct {
	Vault   string `json:"vault"`
	VaultID string `json:"vault_id"`
	Item    string `json:"item"`
	Title   string `json:"title"`
}

type healthItem struct {
	healthRefJS
	Exposed uint64 `json:"exposed"`
	Reused  int    `json:"reused"`
	Weak    bool   `json:"weak"`
	Bits    int    `json:"bits"`
	Old     bool   `json:"old"`
	AgeDays uint64 `json:"age_days"`
	TOTP    bool   `json:"totp_available"`
	Passkey bool   `json:"passkey_available"`
	OneWay  bool   `json:"one_way"`
	WeakWay bool   `json:"weak_way"`
}

func (x *device) refJSON(ref health.Ref) healthRefJS {
	v := logs.ID(ref.Vault)
	return healthRefJS{Vault: x.storedVaultName(v), VaultID: v.String(), Item: logs.ID(ref.Item).String(), Title: ref.Title}
}

func (x *device) printHealthJSON(r *health.Report) {
	out := healthJSON{Items: r.Items, Passwords: r.Passwords, Findings: []healthItem{}, Groups: [][]healthRefJS{},
		Leak: healthLeakJSON{Status: string(r.Leak), Checked: r.Checked},
		Counts: map[string]int{
			"exposed":  r.Count(func(f *health.Finding) bool { return f.Exposed > 0 }),
			"reused":   r.Count(func(f *health.Finding) bool { return f.Reused > 0 }),
			"weak":     r.Count(func(f *health.Finding) bool { return f.Weak }),
			"old":      r.Count(func(f *health.Finding) bool { return f.Old }),
			"totp":     r.Count(func(f *health.Finding) bool { return f.TOTP }),
			"passkey":  r.Count(func(f *health.Finding) bool { return f.Passkey }),
			"one_way":  r.Count(func(f *health.Finding) bool { return f.OneWay }),
			"weak_way": r.Count(func(f *health.Finding) bool { return f.WeakWay }),
		}}
	if r.LeakErr != nil {
		out.Leak.Error = describe(r.LeakErr)
	}
	for _, f := range r.Findings {
		out.Findings = append(out.Findings, healthItem{healthRefJS: x.refJSON(f.Ref), Exposed: f.Exposed, Reused: f.Reused,
			Weak: f.Weak, Bits: f.Bits, Old: f.Old, AgeDays: f.AgeDays, TOTP: f.TOTP, Passkey: f.Passkey,
			OneWay: f.OneWay, WeakWay: f.WeakWay})
	}
	for _, g := range r.Groups {
		refs := make([]healthRefJS, 0, len(g))
		for _, ref := range g {
			refs = append(refs, x.refJSON(ref))
		}
		out.Groups = append(out.Groups, refs)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	invariant(err) // strings, numbers and booleans
	fmt.Fprintln(x.e.stdout, string(b))
}
