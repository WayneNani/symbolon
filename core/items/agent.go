package items

import (
	"strconv"
	"strings"
)

// Agent records (spec/23 §2.2, AG-2…AG-6). An item of type "agent" holds the human's decisions about one AI agent:
// the agent's machine id, the kid of its bundle that the human compared by fingerprint, an optional expiry and the
// secrets the agent may ask for, each with the item and field it releases, the destinations and the longest
// window. The record is display and policy data only; nothing in it drives a request of the client (IT-8).

// Limits of agent records (IT-12, AG-2, AG-3).
const (
	MaxAgentSecrets = 64
	MaxAgentHosts   = 16
	MaxAgentHandle  = 63
	MaxAgentHost    = 253
	MaxAgentLabel   = 63
	// MaxAgentWindow is the longest window of an approval in seconds (one hour).
	MaxAgentWindow = 3600
	// DefaultAgentWindow is the window of a secret without its own (five minutes).
	DefaultAgentWindow = 300
)

// AgentRecord is the record of an agent item (AG-2). Secrets are sorted by handle; handles are unique.
type AgentRecord struct {
	ID      ID            `cbor:"id"`
	Kid     []byte        `cbor:"kid"`
	Expires uint64        `cbor:"expires,omitempty"`
	Secrets []AgentSecret `cbor:"secrets"`
}

// AgentSecret names one secret an agent may ask for (AG-2): its handle, the item of the same vault, the field
// (label or kind; empty: the item's value), the allowed destinations (sorted, unique, AG-3), whether the value may
// go to the agent process (plain mode, AG-15) and the longest window in seconds (0: DefaultAgentWindow).
type AgentSecret struct {
	Handle string   `cbor:"handle"`
	Item   ID       `cbor:"item"`
	Field  string   `cbor:"field,omitempty"`
	Hosts  []string `cbor:"hosts"`
	Plain  bool     `cbor:"plain,omitempty"`
	Window uint64   `cbor:"window,omitempty"`
}

// MaxWindow returns the secret's longest window in seconds.
func (s *AgentSecret) MaxWindow() uint64 {
	if s.Window == 0 {
		return DefaultAgentWindow
	}
	return s.Window
}

// AllowsHost reports whether host is one of the secret's destinations (byte-for-byte, AG-3).
func (s *AgentSecret) AllowsHost(host string) bool { return contains(s.Hosts, host) }

// Secret returns the secret with the handle.
func (r *AgentRecord) Secret(handle string) (AgentSecret, bool) {
	for _, s := range r.Secrets {
		if s.Handle == handle {
			return s, true
		}
	}
	return AgentSecret{}, false
}

// Expired reports whether the record is void at now (Unix seconds, AG-5).
func (r *AgentRecord) Expired(now uint64) bool {
	if r.Expires == 0 {
		return false
	}
	return now >= r.Expires
}

// ok checks an agent record; nil is valid (absent).
func (r *AgentRecord) ok() bool {
	if r == nil {
		return true
	}
	if len(r.Kid) != 32 {
		return false
	}
	if len(r.Secrets) == 0 {
		return false
	}
	if len(r.Secrets) > MaxAgentSecrets {
		return false
	}
	for i := range r.Secrets {
		if !r.Secrets[i].ok() {
			return false
		}
		if i == 0 {
			continue
		}
		if r.Secrets[i-1].Handle >= r.Secrets[i].Handle {
			return false
		}
	}
	return true
}

// ok checks one secret of a record.
func (s *AgentSecret) ok() bool {
	if !ValidAgentHandle(s.Handle) {
		return false
	}
	if !textOK(s.Field, MaxFieldLabel) {
		return false
	}
	if s.Window > MaxAgentWindow {
		return false
	}
	return hostsOK(s.Hosts)
}

// hostsOK checks a list of destinations: 1…MaxAgentHosts hosts in strictly ascending order.
func hostsOK(hosts []string) bool {
	if len(hosts) == 0 {
		return false
	}
	if len(hosts) > MaxAgentHosts {
		return false
	}
	for i, h := range hosts {
		if !ValidAgentHost(h) {
			return false
		}
		if i == 0 {
			continue
		}
		if hosts[i-1] >= h {
			return false
		}
	}
	return true
}

// ValidAgentHandle reports whether h is a handle: [a-z0-9][a-z0-9_-]{0,62} (AG-2).
func ValidAgentHandle(h string) bool {
	if h == "" {
		return false
	}
	if len(h) > MaxAgentHandle {
		return false
	}
	if !lowerAlnum(h[0]) {
		return false
	}
	for i := 1; i < len(h); i++ {
		if !handleByte(h[i]) {
			return false
		}
	}
	return true
}

// handleByte reports whether c may appear after the first byte of a handle.
func handleByte(c byte) bool {
	if lowerAlnum(c) {
		return true
	}
	if c == '_' {
		return true
	}
	return c == '-'
}

// lowerAlnum reports whether c is in a-z or 0-9.
func lowerAlnum(c byte) bool {
	if 'a' <= c {
		return c <= 'z'
	}
	if '0' <= c {
		return c <= '9'
	}
	return false
}

// ValidAgentHost reports whether h is a destination in normal form (AG-3): a lowercase DNS name in A-label form of at
// most 253 bytes with at least two labels of 1…63 bytes of a-z 0-9 - (not starting or ending with -), optionally
// followed by :port with a port 1…65535 in decimal without leading zeros, not 443.
func ValidAgentHost(h string) bool {
	if len(h) > MaxAgentHost+6 {
		return false
	}
	name, port, hasPort := strings.Cut(h, ":")
	if hasPort {
		if !portOK(port) {
			return false
		}
	}
	if name == "" {
		return false
	}
	if len(name) > MaxAgentHost {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !labelOK(l) {
			return false
		}
	}
	return !allDigits(labels[len(labels)-1]) // an IPv4 literal is not a host
}

// portOK reports whether p is a port in canonical decimal, 1…65535, other than the default 443.
func portOK(p string) bool {
	if p == "" {
		return false
	}
	if p[0] == '0' {
		return false
	}
	if !allDigits(p) {
		return false
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return false
	}
	return n != 443
}

// labelOK reports whether l is a DNS label of 1…63 bytes of a-z 0-9 - that neither starts nor ends with -.
func labelOK(l string) bool {
	if l == "" {
		return false
	}
	if len(l) > MaxAgentLabel {
		return false
	}
	if l[0] == '-' {
		return false
	}
	if l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		if !labelByte(l[i]) {
			return false
		}
	}
	return true
}

// labelByte reports whether c is in a-z, 0-9 or -.
func labelByte(c byte) bool {
	if lowerAlnum(c) {
		return true
	}
	return c == '-'
}

// allDigits reports whether s consists of 0-9 only (s is non-empty for every caller).
func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' {
			return false
		}
		if s[i] > '9' {
			return false
		}
	}
	return true
}

// AgentFor returns the record of an agent item for the machine id; ok is false for any other item, an item in the
// trash, a tombstone or an unsupported item (AG-6 a, c).
func (p *Plain) AgentFor(machine ID) (*AgentRecord, bool) {
	if p.Type != TypeAgent {
		return nil, false
	}
	if p.InTrash() {
		return nil, false
	}
	if p.Agent == nil {
		return nil, false // unreachable for a validated plaintext (AG-4 requires agent)
	}
	if p.Agent.ID != machine {
		return nil, false
	}
	return p.Agent, true
}
