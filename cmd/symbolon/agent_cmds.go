package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/internal/broker/job"
)

// AI agents (spec/23, docs/agents.md): the human registers an agent identity (a machine) with the secrets it may
// ask for and decides each request; the agent host asks with 'agent request' (plain mode, AG-15) or through
// symbolon-proxy.

const agentUsage = "agent register|list|approve|deny|revoke|request"

// cmdAgent dispatches the agent commands.
func cmdAgent(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr(agentUsage)
	}
	switch args[0] {
	case "register":
		return agentRegister(ctx, e, args[1:])
	case "list":
		return agentList(ctx, e, args[1:])
	case "approve":
		return agentDecide(ctx, e, args[1:], true)
	case "deny":
		return agentDecide(ctx, e, args[1:], false)
	case "revoke":
		return agentRevoke(ctx, e, args[1:])
	case "request":
		return agentRequest(ctx, e, args[1:])
	}
	return usageErr(agentUsage)
}

// agentAnswer is the answer to the machine request of a registered agent: a hint that it is an agent (no vault).
type agentAnswer struct {
	Agent bool `cbor:"agent"`
}

// secretSpec is one --secret of 'agent register': HANDLE=ITEM[#FIELD|#totp]@HOST[,HOST…][+plain][/WINDOW].
type secretSpec struct {
	handle, item, field string
	hosts               []string
	plain               bool
	totp                bool // #totp: a one-time code of the item's TOTP configuration (AG-23)
	window              uint64
	allow               []items.AgentRule // from --allow (AG-16)
	broker, role        string            // from --broker (AG-17): the broker machine (name or id prefix) and role
	ssh                 bool              // from --broker-ssh (AG-20): the role certifies an SSH key
}

// parseBrokerSpec parses a --broker or --broker-ssh value: HANDLE=MACHINE:ROLE (AG-17, AG-20), MACHINE an id prefix
// of a machine this device compared, ROLE a broker role name.
func parseBrokerSpec(s string) (handle, machine, role string, err error) {
	bad := usageErr("invalid --broker %q (HANDLE=MACHINE:ROLE, e.g. forgejo=1a2b3c4d:forgejo-ci)", s)
	handle, rest, _ := strings.Cut(s, "=")
	if !items.ValidAgentHandle(handle) {
		return "", "", "", bad
	}
	machine, role, _ = strings.Cut(rest, ":")
	if machine == "" {
		return "", "", "", bad
	}
	if !items.ValidBrokerRole(role) {
		return "", "", "", bad
	}
	return handle, machine, role, nil
}

// addBrokers attaches the --broker and --broker-ssh values to their secrets: every handle must be one of a --secret,
// at most once. A secret with a broker names no item (HANDLE=@HOST…); every other secret names one. A secret of an SSH
// broker role has no --allow rules (they describe HTTP requests, AG-20).
func addBrokers(specs []secretSpec, brokers, sshBrokers []string) error {
	for n, b := range slices.Concat(brokers, sshBrokers) {
		h, m, r, err := parseBrokerSpec(b)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(specs, func(sp secretSpec) bool { return sp.handle == h })
		if i < 0 {
			return usageErr("--broker names handle %s, which no --secret has", h)
		}
		if specs[i].broker != "" {
			return usageErr("--broker names handle %s twice", h)
		}
		specs[i].broker, specs[i].role, specs[i].ssh = m, r, n >= len(brokers)
	}
	for _, sp := range specs {
		if err := sp.itemOrBroker(); err != nil {
			return err
		}
	}
	return nil
}

// itemOrBroker checks that a secret names either an item or a broker, and a window its kind may have (AG-2).
func (sp secretSpec) itemOrBroker() error {
	if sp.window > items.MaxAgentWindowShort && (sp.plain || sp.broker != "") {
		return usageErr("--secret %s: more than 1h is possible only for a value that symbolon-proxy injects "+
			"(no +plain, no broker)", sp.handle)
	}
	if sp.broker == "" {
		if sp.item == "" {
			return usageErr("--secret %s names no item (only a secret with --broker has none)", sp.handle)
		}
		return sp.totpOK()
	}
	if sp.totp {
		return usageErr("--secret %s has a --broker and #totp", sp.handle)
	}
	if sp.item != "" {
		return usageErr("--secret %s has a --broker and names an item: use HANDLE=@HOST…", sp.handle)
	}
	if sp.field != "" {
		return usageErr("--secret %s has a --broker and names a field", sp.handle)
	}
	if sp.ssh {
		if len(sp.allow) != 0 {
			return usageErr("--secret %s has a --broker-ssh and --allow rules (they describe HTTP requests)", sp.handle)
		}
	}
	return nil
}

// totpOK checks a secret with #totp (AG-23): a code is released in plain mode only and has no --allow rules.
func (sp secretSpec) totpOK() error {
	if !sp.totp {
		return nil
	}
	if !sp.plain {
		return usageErr("--secret %s releases a TOTP code: add +plain (a code of 6 to 8 digits is too short for "+
			"symbolon-proxy; it goes to the agent process)", sp.handle)
	}
	if len(sp.allow) != 0 {
		return usageErr("--secret %s releases a TOTP code and has --allow rules (they describe HTTP requests)", sp.handle)
	}
	return nil
}

// parseAllowSpec parses an --allow value: HANDLE=METHOD[,METHOD…]:PATH (AG-16). Methods are uppercased, sorted and
// deduplicated; the path is a pattern of items.ValidAgentPattern.
func parseAllowSpec(s string) (string, items.AgentRule, error) {
	bad := usageErr("invalid --allow %q (HANDLE=METHOD[,METHOD…]:PATH, e.g. forgejo=GET,HEAD:/api/v1/repos/*/issues/**)", s)
	handle, rest, _ := strings.Cut(s, "=")
	if !items.ValidAgentHandle(handle) {
		return "", items.AgentRule{}, bad
	}
	methods, path, found := strings.Cut(rest, ":")
	if !found {
		return "", items.AgentRule{}, bad
	}
	var r items.AgentRule
	for m := range strings.SplitSeq(methods, ",") {
		r.Methods = append(r.Methods, strings.ToUpper(m))
	}
	slices.Sort(r.Methods)
	r.Methods = slices.Compact(r.Methods)
	r.Path = path
	if !items.ValidAgentRules([]items.AgentRule{r}) {
		return "", items.AgentRule{}, bad
	}
	return handle, r, nil
}

// addRules attaches the --allow rules to their secrets: every handle must be one of a --secret, a path at most once
// per handle, at most items.MaxAgentRules per secret.
func addRules(specs []secretSpec, allows []string) error {
	for _, a := range allows {
		h, r, err := parseAllowSpec(a)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(specs, func(sp secretSpec) bool { return sp.handle == h })
		if i < 0 {
			return usageErr("--allow names handle %s, which no --secret has", h)
		}
		specs[i].allow = append(specs[i].allow, r)
	}
	for i := range specs {
		slices.SortFunc(specs[i].allow, func(a, b items.AgentRule) int { return strings.Compare(a.Path, b.Path) })
		if !items.ValidAgentRules(specs[i].allow) {
			return usageErr("the --allow rules of %s name a path twice or are more than %d", specs[i].handle,
				items.MaxAgentRules)
		}
	}
	return nil
}

// totpField after # in a --secret names the item's TOTP configuration instead of a field (AG-23).
const totpField = "totp"

// parseSecretSpec parses a --secret value. Hosts are lowercased, sorted and deduplicated; the window is a duration
// of at most twelve hours.
func parseSecretSpec(s string) (secretSpec, error) {
	bad := usageErr("invalid --secret %q (HANDLE=ITEM[#FIELD|#totp]@HOST[,HOST…][+plain][/WINDOW])", s)
	handle, rest, _ := strings.Cut(s, "=") // without "=" the handle is the whole value and rest is empty
	if !items.ValidAgentHandle(handle) {
		return secretSpec{}, bad
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 { // an empty item is a secret with a broker (addBrokers)
		return secretSpec{}, bad
	}
	sp := secretSpec{handle: handle}
	sp.item, sp.field, _ = strings.Cut(rest[:at], "#")
	if sp.field == totpField {
		sp.field, sp.totp = "", true
	}
	hosts := rest[at+1:]
	if w, d, found := strings.Cut(hosts, "/"); found {
		dur, err := time.ParseDuration(d)
		if err != nil {
			return secretSpec{}, bad
		}
		sec := uint64(max(dur/time.Second, 0))
		if sec == 0 {
			return secretSpec{}, bad
		}
		if sec > items.MaxAgentWindow {
			return secretSpec{}, bad
		}
		hosts, sp.window = w, sec
	}
	hosts, sp.plain = strings.CutSuffix(hosts, "+plain")
	for h := range strings.SplitSeq(hosts, ",") {
		h = strings.ToLower(h)
		if !items.ValidAgentHost(h) {
			return secretSpec{}, usageErr("invalid host %q in --secret (a DNS name, optionally :port)", h)
		}
		sp.hosts = append(sp.hosts, h)
	}
	slices.Sort(sp.hosts)
	sp.hosts = slices.Compact(sp.hosts)
	return sp, nil
}

// agentRegister registers an agent identity (23 AG-1): the machine that waits in 'machine init' (or one compared
// before) is compared by fingerprint, registered at the server and described by an agent record in the vault,
// which lists the secrets it may ask for. Registering the same agent again replaces its record.
func agentRegister(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "agent register", "--secret HANDLE=ITEM[#FIELD|#totp]@HOST[,HOST…][+plain][/WINDOW]… "+
		"[--allow HANDLE=METHOD[,METHOD…]:PATH…] [--broker HANDLE=MACHINE:ROLE…] [--broker-ssh HANDLE=MACHINE:ROLE…] "+
		"[--vault V] [--name NAME] [--expires 30d] [<machine name | id prefix>]")
	var specs, allows, brokers, sshBrokers multi
	fs.Var(&specs, "secret", "a secret the agent may ask for (repeatable)")
	fs.Var(&allows, "allow", "restrict a secret to these methods and path pattern (repeatable; default: every request)")
	fs.Var(&brokers, "broker", "let a symbolon-broker mint a short-lived token for a secret: HANDLE=MACHINE:ROLE (repeatable)")
	fs.Var(&sshBrokers, "broker-ssh", "let a symbolon-broker certify an SSH key for a secret: HANDLE=MACHINE:ROLE (repeatable)")
	vaultName := fs.String("vault", personalArg, "vault of the record and of the secrets")
	name := fs.String("name", "", "the agent's name as shown in approvals (default: the machine's name)")
	expires := fs.String("expires", "", "the record expires after this time (e.g. 30d; default: never)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(specs) == 0 {
		return usageErr("agent register needs at least one --secret")
	}
	if len(pos) > 1 {
		return usageErr("agent register --secret … [--vault V] [--name N] [--expires D] [<machine>]")
	}
	parsed := make([]secretSpec, 0, len(specs))
	for _, s := range specs {
		sp, err := parseSecretSpec(s)
		if err != nil {
			return err
		}
		parsed = append(parsed, sp)
	}
	if err := addRules(parsed, allows); err != nil {
		return err
	}
	if err := addBrokers(parsed, brokers, sshBrokers); err != nil {
		return err
	}
	var ttl uint64
	if *expires != "" {
		if ttl, err = parseTTL(*expires); err != nil {
			return err
		}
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
	v, err := x.resolveVault(*vaultName)
	if err != nil {
		return err
	}
	if x.eng.VaultLog(v).CanWrite(x.d.Log().Account(), x.eng.VaultLog(v).Head()) != nil {
		return cliError("this account may only read " + *vaultName + ": the agent record cannot be written there")
	}
	secrets, err := x.agentSecrets(ctx, v, parsed)
	if err != nil {
		return err
	}
	x.hold.reopen = true // while it waits for the machine and for the fingerprint
	req, pending, err := x.findMachine(ctx, which)
	if err != nil {
		return err
	}
	if _, err := x.agentRecordItem(v, req.Machine); err != nil { // before the machine is registered
		return err
	}
	if err := x.compareMachine(req); err != nil {
		return err
	}
	if err := x.conn.RegisterMachine(ctx, req.Machine, req.Bundle); err != nil {
		return err
	}
	kid := req.Bundle.Kid()
	if err := x.eng.PinMachine(req.Machine, kid); err != nil {
		return err
	}
	title := *name
	if title == "" {
		title = req.Name
	}
	rec := &items.AgentRecord{ID: items.ID(req.Machine), Kid: kid[:], Secrets: secrets}
	if ttl > 0 {
		rec.Expires = e.clock() + ttl
	}
	item, err := x.agentRecordItem(v, req.Machine)
	if err != nil {
		return err
	}
	if err := x.writeAgentRecord(ctx, v, item, title, rec); err != nil {
		return err
	}
	if pending {
		answer, _ := cbor.Marshal(agentAnswer{Agent: true}) // fixed types always encode
		if err := x.conn.CompleteMachineRequest(ctx, req.Machine, answer); err != nil {
			return err
		}
	}
	fmt.Fprintf(e.stdout, "Registered agent %q (%s) with %d secrets in %s.\n", title, shortID(req.Machine),
		len(secrets), *vaultName)
	return nil
}

// writeAgentRecord writes the record of an agent as a new item or into the item of its live record, which keeps its
// other content (notes, tags). A record that another device changed since it was read is not replaced.
func (x *device) writeAgentRecord(ctx context.Context, v, item logs.ID, title string, rec *items.AgentRecord) error {
	seen, _ := x.eng.VaultState(v).Lookup(items.ID(item)) // zero for a new item
	return x.writeItemWith(ctx, v, item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if cur == nil {
			return &items.Plain{Type: items.TypeAgent, Title: title, Agent: rec}, nil
		}
		cp, err := seenOnly(cur, seen)
		if err != nil {
			return nil, err
		}
		q := *cp
		q.Title, q.Agent = title, rec
		return carryAttachments(k, cur, &q)
	})
}

// compareMachine makes the user type the fingerprint of a machine compared for the first time (MK-2, AG-1); a
// pinned machine must present the pinned key.
func (x *device) compareMachine(req *machine.Request) error {
	kid := req.Bundle.Kid()
	pin, pinned := x.eng.MachinePin(req.Machine)
	if pinned {
		if pin.Kid != kid {
			return fmt.Errorf("%w: machine %s presents another key than the one compared before", crypto.ErrKeyChanged,
				shortID(req.Machine))
		}
		return nil
	}
	fmt.Fprintf(x.e.stdout, "Machine %q (%s) asks to become an agent of this account.\n", req.Name, shortID(req.Machine))
	typed, err := x.e.line("Type the fingerprint that 'symbolon machine init' printed on the agent's host: ")
	if err != nil {
		return err
	}
	return machine.MatchFingerprint(typed, kid)
}

// agentSecrets resolves the items of the --secret values in the vault (each must exist and hold the field) and the
// brokers of the secrets with --broker.
func (x *device) agentSecrets(ctx context.Context, v logs.ID, specs []secretSpec) ([]items.AgentSecret, error) {
	out := make([]items.AgentSecret, 0, len(specs))
	for _, sp := range specs {
		if sp.broker != "" {
			b, err := x.brokerOf(ctx, sp)
			if err != nil {
				return nil, err
			}
			out = append(out, items.AgentSecret{Handle: sp.handle, Hosts: sp.hosts, Plain: sp.plain, Window: sp.window,
				Allow: sp.allow, Broker: b})
			continue
		}
		id, p, err := x.findItem(v, sp.item)
		if err != nil {
			return nil, err
		}
		if err := x.ownSecret(v, id, p); err != nil {
			return nil, err
		}
		if sp.totp {
			if _, err := agent.TOTPOf(p); err != nil {
				return nil, cliError(fmt.Sprintf("item %q has no TOTP configuration for --secret %s", p.Title, sp.handle))
			}
			out = append(out, items.AgentSecret{Handle: sp.handle, Item: items.ID(id), Hosts: sp.hosts, Plain: true,
				Window: sp.window, TOTP: true})
			continue
		}
		val, err := agent.Value(p, sp.field)
		if err != nil {
			return nil, cliError(fmt.Sprintf("item %q has no value for --secret %s", p.Title, sp.handle))
		}
		if err := x.shortValue(sp, len(val)); err != nil {
			return nil, err
		}
		out = append(out, items.AgentSecret{Handle: sp.handle, Item: items.ID(id), Field: sp.field, Hosts: sp.hosts,
			Plain: sp.plain, Window: sp.window, Allow: sp.allow})
	}
	slices.SortFunc(out, func(a, b items.AgentSecret) int { return strings.Compare(a.Handle, b.Handle) })
	for i := 1; i < len(out); i++ {
		if out[i].Handle == out[i-1].Handle {
			return nil, usageErr("handle %s is given twice", out[i].Handle)
		}
	}
	return out, nil
}

// ownSecret refuses an item of a shared vault whose current revision another account wrote: every request for it would
// be refused (AG-9).
func (x *device) ownSecret(v, item logs.ID, p *items.Plain) error {
	rev, err := x.eng.Open(v, item)
	if err != nil {
		return err
	}
	if logs.ID(rev.Header.Author.Account) != x.d.Log().Account() {
		return cliError(fmt.Sprintf("item %q was last written by another account; check it and save it again with "+
			"'symbolon item edit' before an agent can use it (23 AG-9)", p.Title))
	}
	return nil
}

// brokerOf resolves the broker of a secret (AG-17): a machine of the account that is not revoked, whose id starts
// with the given prefix and that this device compared by fingerprint ('symbolon machine approve'); the record pins
// the compared kid.
func (x *device) brokerOf(ctx context.Context, sp secretSpec) (*items.AgentBroker, error) {
	registered, err := x.conn.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	var found []*items.AgentBroker
	for _, m := range registered {
		if m.Revoked {
			continue
		}
		if !prefixOf(m.Machine, sp.broker) {
			continue
		}
		pin, pinned := x.eng.MachinePin(m.Machine)
		if !pinned {
			continue
		}
		if pin.Kid != m.Bundle.Kid() {
			return nil, fmt.Errorf("%w: machine %s presents another key than the one compared before",
				crypto.ErrKeyChanged, shortID(m.Machine))
		}
		found = append(found, &items.AgentBroker{Machine: items.ID(m.Machine), Kid: pin.Kid[:], Role: sp.role, SSH: sp.ssh})
	}
	if len(found) != 1 {
		return nil, cliError(fmt.Sprintf("--broker %s: %d machines compared on this device match %q (approve the "+
			"broker with 'symbolon machine approve' first; name it by an id prefix of at least 4 hex digits)",
			sp.handle, len(found), sp.broker))
	}
	return found[0], nil
}

// shortValue handles a value shorter than agent.MinProxyValue (23 PX-12): symbolon-proxy cannot protect it, so a
// secret without +plain is refused and one with +plain gets a note that requests in proxy mode will be refused.
func (x *device) shortValue(sp secretSpec, n int) error {
	if n >= agent.MinProxyValue {
		return nil
	}
	if !sp.plain {
		return cliError(fmt.Sprintf("the value for --secret %s is shorter than %d bytes: symbolon-proxy cannot "+
			"protect it (an API that echoes text would reveal it); use a longer token or add +plain to release it to "+
			"the agent process", sp.handle, agent.MinProxyValue))
	}
	fmt.Fprintf(x.e.stderr, "Note: the value for --secret %s is shorter than %d bytes; only plain mode can use it, "+
		"requests through symbolon-proxy will be refused.\n", sp.handle, agent.MinProxyValue)
	return nil
}

// agentRecordItem returns the item of the live record of a machine in the vault, or a new id. A record in another vault
// is an error: with two records every request of the machine would be refused as ambiguous (AG-6 d).
func (x *device) agentRecordItem(v, m logs.ID) (logs.ID, error) {
	vaults, err := x.readVaults()
	if err != nil {
		return logs.ID{}, err
	}
	cands, err := x.agentCandidates(vaults)
	if err != nil {
		return logs.ID{}, err
	}
	f, err := agent.FindRecord(cands, x.d.Log().Account(), m)
	if errors.Is(err, agent.ErrNoRecord) {
		return logs.NewID(), nil
	}
	if err != nil {
		return logs.ID{}, err
	}
	if f.Vault != v {
		return logs.ID{}, cliError(fmt.Sprintf("this machine is already the agent %q in vault %s; name that vault with "+
			"--vault, or run 'symbolon agent revoke' first", f.Name, x.vaultName(f.Vault)))
	}
	return f.Item, nil
}

// agentCandidates returns the items of vaults with their authors as candidates of a record lookup.
func (x *device) agentCandidates(vaults []logs.ID) ([]agent.Candidate, error) {
	var out []agent.Candidate
	for _, v := range vaults {
		es, err := x.entries(v)
		if err != nil {
			return nil, err
		}
		for _, en := range es {
			out = append(out, agent.Candidate{Vault: v, Item: en.id, Author: en.author, Plain: en.plain})
		}
	}
	return out, nil
}

// readVaults returns the vaults this device reads, in which it looks for agent records (AG-6 a): the personal vault,
// the secrets vaults and the vaults shared with the account. A vault that an org's policy refuses or that waits for a
// release is not read; the opening of the device reported it.
func (x *device) readVaults() ([]logs.ID, error) {
	all, err := x.agentVaults()
	if err != nil {
		return nil, err
	}
	var out []logs.ID
	for _, v := range all {
		if _, err := x.eng.HeldPolicy(v); policyRefused(err) {
			continue
		}
		if _, waits := x.waiting[v]; waits {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// agentViews lists and checks the open agent requests (AG-9).
func (x *device) agentViews(ctx context.Context) ([]logs.ID, []sync.AgentRequestView, error) {
	vaults, err := x.readVaults()
	if err != nil {
		return nil, nil, err
	}
	vs, err := x.eng.AgentRequests(ctx, x.conn, x.d, vaults)
	return vaults, vs, err
}

// agentList prints the open agent requests (AG-10); refused ones with the reason.
func agentList(ctx context.Context, e *env, args []string) error {
	if _, err := parse(flags(e, "agent list", ""), args); err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	_, vs, err := x.agentViews(ctx)
	if err != nil {
		return err
	}
	if len(vs) == 0 {
		fmt.Fprintln(e.stdout, "No open agent requests.")
		return nil
	}
	for _, v := range vs {
		printAgentView(e, v)
	}
	return nil
}

// printAgentView prints one request: the authenticated facts first, the purpose quoted as the agent's claim.
func printAgentView(e *env, v sync.AgentRequestView) {
	fmt.Fprintf(e.stdout, "Request %s from machine %s\n", shortID(v.Server.ID), shortID(v.Server.Machine))
	if v.Err != nil {
		fmt.Fprintf(e.stdout, "  refused: %s\n", describe(v.Err))
		return
	}
	r := v.Request
	field := v.Secret.Field
	if field == "" {
		field = "value"
	}
	if b := v.Secret.Broker; b != nil {
		field = "short-lived token of symbolon-broker " + shortID(logs.ID(b.Machine))
	}
	mode := "injected by symbolon-proxy (the agent never sees it)"
	if r.Mode == agent.ModePlain {
		mode = "plaintext to the agent process"
	}
	allowed := describeRules(v.Secret.Allow, r.Mode)
	window := (time.Duration(v.Granted) * time.Second).String() //nolint:gosec // G115: ≤ items.MaxAgentWindow
	title := oneLine(v.Title)
	if v.Secret.TOTP {
		title = "one-time code (TOTP) from " + title
		field = "the TOTP key stays on this device"
		allowed = "the code for the destination (advisory: the agent process holds it until its period ends)"
		window = "until the code's period ends, at most " + window
	}
	if v.Secret.SSH() {
		field = "SSH certificate of symbolon-broker " + shortID(logs.ID(v.Secret.Broker.Machine)) + " for host " + r.Destination()
		mode, allowed = sshMode(r.Mode)
	}
	fmt.Fprintf(e.stdout, "  agent:       %s (fingerprint %s)\n", oneLine(v.Agent.Name), v.Agent.Fingerprint())
	fmt.Fprintf(e.stdout, "  code:        %s (confirmation code: compare it with the agent's output)\n",
		r.ConfirmCode())
	fmt.Fprintf(e.stdout, "  secret:      %s (%s, handle %s)\n", title, oneLine(field), oneLine(r.Handle))
	fmt.Fprintf(e.stdout, "  destination: %s\n", oneLine(r.Destination()))
	if v.Secret.SSH() {
		fmt.Fprintf(e.stdout, "  ssh key:     %s (generated by the agent side for this request)\n", r.SSHFingerprint())
	}
	fmt.Fprintf(e.stdout, "  mode:        %s\n", mode)
	fmt.Fprintf(e.stdout, "  allowed:     %s\n", oneLine(allowed))
	fmt.Fprintf(e.stdout, "  window:      %s\n", window)
	fmt.Fprintf(e.stdout, "  asked at:    %s\n", unix(r.Created))
	if r.Purpose != "" {
		fmt.Fprintf(e.stdout, "  purpose:     %q (stated by the agent, unverified)\n", r.Purpose)
	}
}

// sshMode describes the mode and what an SSH certificate allows (AG-10, AG-20): with symbolon-proxy the key stays in
// the proxy's agent, restricted to the host keys of the broker role; in plain mode the agent process holds key and
// certificate and the host is advisory.
func sshMode(mode string) (string, string) {
	if mode == agent.ModePlain {
		return "key and certificate to the agent process",
			"SSH logins as the broker role's principals (host advisory: the agent process holds the key)"
	}
	return "key held by symbolon-proxy's SSH agent (the agent never sees it)",
		"SSH logins as the broker role's principals to the host keys of the broker role"
}

// describeRules describes the allow rules of a secret (AG-16) for the approval: enforced by symbolon-proxy,
// advisory in plain mode.
func describeRules(rules []items.AgentRule, mode string) string {
	if len(rules) == 0 {
		return "every request to the destination"
	}
	parts := make([]string, len(rules))
	for i, r := range rules {
		parts[i] = strings.Join(r.Methods, ",") + " " + r.Path
	}
	out := strings.Join(parts, "; ")
	if mode == agent.ModePlain {
		out += " (advisory: the agent process holds the value)"
	}
	return out
}

// agentDecide approves or denies one open request (AG-10, AG-11). An approval asks for a typed "yes" unless --yes.
func agentDecide(ctx context.Context, e *env, args []string, approve bool) error {
	verb := map[bool]string{true: "approve", false: "deny"}[approve]
	fs := flags(e, "agent "+verb, "[--yes] <request id prefix>")
	sure := fs.Bool("yes", false, "approve without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("agent %s <request id prefix>", verb)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	vaults, vs, err := x.agentViews(ctx)
	if err != nil {
		return err
	}
	var hits []sync.AgentRequestView
	for _, v := range vs {
		if prefixOf(v.Server.ID, pos[0]) {
			hits = append(hits, v)
		}
	}
	if len(hits) != 1 {
		return usageErr("%d open requests match %q (symbolon agent list)", len(hits), pos[0])
	}
	v := hits[0]
	printAgentView(e, v)
	if v.Err != nil {
		return v.Err
	}
	if approve && !*sure {
		answer, err := e.line("Release this secret to the agent? Type yes: ")
		if err != nil {
			return err
		}
		if answer != "yes" {
			return cliError("not approved")
		}
	}
	if _, err := x.eng.DecideAgent(ctx, x.conn, x.d, vaults, v.Server.ID, v.Request.Hash(), approve); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "%s request %s.\n", map[bool]string{true: "Approved", false: "Denied"}[approve],
		shortID(v.Server.ID))
	return nil
}

// agentRevoke revokes an agent (AG-5): its record goes to the trash and the machine is revoked at the server.
func agentRevoke(ctx context.Context, e *env, args []string) error {
	pos, err := parse(flags(e, "agent revoke", "<agent name | machine id prefix>"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("agent revoke <agent name | machine id prefix>")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	vaults, err := x.readVaults()
	if err != nil {
		return err
	}
	cands, err := x.agentCandidates(vaults)
	if err != nil {
		return err
	}
	machines, err := x.conn.ListMachines(ctx)
	if err != nil {
		return err
	}
	var hits []agent.Candidate
	for _, c := range cands {
		if !agentNamed(c.Plain, pos[0]) {
			continue
		}
		// In a shared vault others have agents, too: an own one was written by this account or runs on its machine.
		own := slices.ContainsFunc(machines, func(m client.RegisteredMachine) bool {
			return m.Machine == logs.ID(c.Plain.Agent.ID)
		})
		if own || c.Author == x.d.Log().Account() {
			hits = append(hits, c)
		}
	}
	if len(hits) != 1 {
		return usageErr("%d agents match %q", len(hits), pos[0])
	}
	c := hits[0]
	if err := x.trashItem(ctx, c.Vault, c.Item, c.Plain); err != nil {
		return err
	}
	m := logs.ID(c.Plain.Agent.ID)
	if err := x.conn.RevokeMachine(ctx, m); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Revoked agent %q (machine %s).\n", c.Plain.Title, shortID(m))
	return nil
}

// agentNamed reports whether p is a live agent record with the title or a machine id prefix name.
func agentNamed(p *items.Plain, name string) bool {
	if !listed(p) {
		return false
	}
	if p.Type != items.TypeAgent {
		return false
	}
	if p.Title == name {
		return true
	}
	return prefixOf(logs.ID(p.Agent.ID), name)
}

// agentRequest asks for one secret in plain mode (AG-15) from the agent's host and prints the value; with --ssh it
// generates an Ed25519 key for the request and writes the key and the broker's certificate (AG-20, AG-22).
func agentRequest(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "agent request", "--host HOST [--purpose TEXT] [--window 5m] [--timeout 2m] [--broker URL "+
		"[--broker-ca FILE]] [--ssh DIR] <handle>")
	host := fs.String("host", "", "where the value will be used (shown to the human)")
	purpose := fs.String("purpose", "", "why (shown to the human as stated by the agent)")
	window := fs.Duration("window", 5*time.Minute, "how long the value may be used")
	timeout := fs.Duration("timeout", 2*time.Minute, "how long to wait for the decision (at most 9m)")
	brokerURL := fs.String("broker", e.getenv("SYMBOLON_BROKER"), "URL of the symbolon-broker for secrets with a broker")
	brokerCA := fs.String("broker-ca", "", "PEM file of the broker's CA (default: the system roots)")
	sshDir := fs.String("ssh", "", "directory for an SSH key and the broker's certificate (a secret of an SSH broker role)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("agent request --host HOST [--purpose TEXT] [--window 5m] [--timeout 2m] [--broker URL] <handle>")
	}
	bc, err := agentBroker(*brokerURL, *brokerCA)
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
	st := m.State()
	t, err := e.net.DialMachine(ctx, st.Server, st.Trust.Account.Account, m.Identity())
	if err != nil {
		return err
	}
	asker := agentclient.New(m, e.now, e.sleep, 0)
	if bc != nil {
		asker.WithBroker(bc)
	}
	p := agent.Params{Handle: pos[0], Hosts: []string{strings.ToLower(*host)}, Mode: agent.ModePlain,
		Window: uint64(max(*window/time.Second, 0)), Purpose: *purpose}
	var key *crypto.SSHKey
	if *sshDir != "" {
		key = newAgentSSHKey()
		p.SSHKey = key.PublicBlob()
	}
	r, d, err := asker.Ask(ctx, t, p, *timeout, func(r *agent.Request) {
		printConfirm(e, r, m.Identity().Fingerprint())
	})
	if errors.Is(err, agent.ErrInvalid) {
		return usageErr("invalid handle, host, window (1s…12h) or purpose (≤ 200 bytes, no control characters)")
	}
	if err != nil {
		return err
	}
	if key != nil {
		return writeAgentSSH(e, *sshDir, key, r, d)
	}
	if d.TOTP {
		fmt.Fprintf(e.stderr, "symbolon: one-time code (TOTP), valid for at most %s\n",
			time.Duration(d.Window)*time.Second) //nolint:gosec // G115: ≤ 3600
	}
	_, err = fmt.Fprintln(e.stdout, string(d.Value))
	return err
}

// printConfirm names the stored request's confirmation code and the agent's fingerprint on stderr before the wait
// (AG-27): the device shows both in its dialog, so the human can tell this request from one of another session of
// the same agent identity. Stdout stays the value only.
func printConfirm(e *env, r *agent.Request, fingerprint string) {
	fmt.Fprintf(e.stderr, "Confirmation code: %s (the approval dialog shows the same code for this request)\n",
		r.ConfirmCode())
	fmt.Fprintf(e.stderr, "Agent fingerprint: %s\n", fingerprint)
	fmt.Fprintln(e.stderr, "Waiting for a decision on a device of the owner (symbolon agent list)...")
}

// newAgentSSHKey generates the key of an SSH request (the tests know it in advance).
var newAgentSSHKey = job.NewSSHKey

// writeAgentSSH writes the request's key and the broker's certificate into dir (as 'broker run --ssh': id_ed25519
// with mode 0600 and id_ed25519-cert.pub) and names them on stderr (AG-22). The decision of a request with a key
// carries a token, and its value was checked as an SSH token for exactly this key when it was opened (AG-21): a
// value that is none (a broker role of another kind) never gets here.
func writeAgentSSH(e *env, dir string, key *crypto.SSHKey, r *agent.Request, d *agent.Decision) error {
	_, info, _ := agent.OpenSSHToken(r, d.Value) // checked by Ask (AG-21)
	keyPath, certPath, err := job.WriteSSH(dir, key, info.Line())
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "symbolon: SSH key %s and certificate %s (serial %d, valid until %s)\n", keyPath, certPath,
		info.Serial, unix(info.ValidBefore))
	return nil
}

// agentBroker returns the client of the broker that redeems grants (23 AG-19), or nil without --broker.
func agentBroker(url, ca string) (*agentclient.BrokerClient, error) {
	if url == "" {
		return nil, nil
	}
	var roots *x509.CertPool
	if ca != "" {
		r, err := brokerRoots(ca)
		if err != nil {
			return nil, err
		}
		roots = r
	}
	bc, err := agentclient.NewBrokerClient(url, roots)
	if err != nil {
		return nil, usageErr("--broker: %v", err)
	}
	return bc, nil
}
