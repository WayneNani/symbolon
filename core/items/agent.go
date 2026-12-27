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
	// MaxAgentWindow is the longest window of an approval in seconds (twelve hours), for a value that only
	// symbolon-proxy holds: the proxy drops it when the agent or the approving device is revoked (PX-21).
	MaxAgentWindow = 12 * 3600
	// MaxAgentWindowShort is the longest window of every other secret (one hour): one the agent process may hold (plain)
	// and one a broker mints.
	MaxAgentWindowShort = 3600
	// DefaultAgentWindow is the window of a secret without its own (five minutes).
	DefaultAgentWindow = 300
	// MaxAgentRules bounds the allow rules of a secret and MaxAgentPath the bytes of a rule's path pattern (AG-16).
	// Both keep a decision that carries the rules of a secret below agent.DecisionPayload.
	MaxAgentRules = 16
	MaxAgentPath  = 128
)

// AgentMethods are the HTTP methods an allow rule may name, in ascending order (AG-16).
var AgentMethods = []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}

// AgentRecord is the record of an agent item (AG-2). Secrets are sorted by handle; handles are unique.
type AgentRecord struct {
	ID      ID            `cbor:"id"`
	Kid     []byte        `cbor:"kid"`
	Expires uint64        `cbor:"expires,omitempty"`
	Secrets []AgentSecret `cbor:"secrets"`
}

// AgentSecret names one secret an agent may ask for (AG-2): its handle, the item of the same vault, the field
// (label or kind; empty: the item's value), the allowed destinations (sorted, unique, AG-3), whether the value may
// go to the agent process (plain mode, AG-15), the longest window in seconds (0: DefaultAgentWindow) and the
// requests the value may be used for (AG-16; none: every request to the destinations). With Broker set the value is
// a short-lived token the broker mints (AG-17); Item is then the zero id and Field empty. With TOTP set the value is
// a one-time code of the item's TOTP configuration that the device computes (AG-23); the TOTP key never leaves it.
type AgentSecret struct {
	Handle string       `cbor:"handle"`
	Item   ID           `cbor:"item"`
	Field  string       `cbor:"field,omitempty"`
	Hosts  []string     `cbor:"hosts"`
	Plain  bool         `cbor:"plain,omitempty"`
	Window uint64       `cbor:"window,omitempty"`
	Allow  []AgentRule  `cbor:"allow,omitempty"`
	Broker *AgentBroker `cbor:"broker,omitempty"`
	TOTP   bool         `cbor:"totp,omitempty"`
}

// AgentBroker names the symbolon-broker that mints a short-lived token for a secret instead of releasing an item's
// value (AG-17): the broker's machine id, the kid of its bundle that the human compared by fingerprint and the
// broker role (spec/22 BR-38) whose adapter mints the token. A secret with a broker has neither item nor field.
// With SSH the role is an agent role of kind ssh: the broker certifies a key the agent side generated for the request
// (AG-20) instead of minting an HTTP token, and the secret has no allow rules (they describe HTTP requests).
type AgentBroker struct {
	Machine ID     `cbor:"machine"`
	Kid     []byte `cbor:"kid"`
	Role    string `cbor:"role"`
	SSH     bool   `cbor:"ssh,omitempty"`
}

// AgentRule allows requests with one of its methods (sorted, unique, from AgentMethods) whose path matches its
// pattern (AG-16).
type AgentRule struct {
	Methods []string `cbor:"methods"`
	Path    string   `cbor:"path"`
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
	if s.Window > s.windowLimit() {
		return false
	}
	if !ValidAgentRules(s.Allow) {
		return false
	}
	if !s.brokerOK() {
		return false
	}
	if !s.totpOK() {
		return false
	}
	return ValidAgentHosts(s.Hosts)
}

// windowLimit returns the longest window the secret may have (AG-2).
func (s *AgentSecret) windowLimit() uint64 {
	if s.Plain {
		return MaxAgentWindowShort
	}
	if s.Broker != nil {
		return MaxAgentWindowShort
	}
	return MaxAgentWindow
}

// brokerOK checks the broker of a secret (AG-17): absent, or a 32-byte kid, a role name and no item or field; an SSH
// broker without allow rules (AG-20).
func (s *AgentSecret) brokerOK() bool {
	b := s.Broker
	if b == nil {
		return true
	}
	if len(b.Kid) != 32 {
		return false
	}
	if !ValidBrokerRole(b.Role) {
		return false
	}
	if s.Item != (ID{}) {
		return false
	}
	if b.SSH {
		if len(s.Allow) != 0 {
			return false
		}
	}
	return s.Field == ""
}

// totpOK checks a secret that releases a TOTP code (AG-23): no field, no broker, no allow rules, and plain mode
// allowed (a code of 6…8 digits is too short for symbolon-proxy, PX-12; it is released to the agent process only).
func (s *AgentSecret) totpOK() bool {
	if !s.TOTP {
		return true
	}
	if s.Field != "" {
		return false
	}
	if s.Broker != nil {
		return false
	}
	if len(s.Allow) != 0 {
		return false
	}
	return s.Plain
}

// SSH reports whether the secret is an SSH certificate of a broker (AG-20).
func (s *AgentSecret) SSH() bool {
	if s.Broker == nil {
		return false
	}
	return s.Broker.SSH
}

// ValidBrokerRole reports whether r is a broker role name: [a-z0-9][a-z0-9-]{0,62} (spec/22 BR-13).
func ValidBrokerRole(r string) bool {
	if r == "" {
		return false
	}
	if len(r) > MaxAgentHandle {
		return false
	}
	if !lowerAlnum(r[0]) {
		return false
	}
	for i := 1; i < len(r); i++ {
		if !roleByte(r[i]) {
			return false
		}
	}
	return true
}

// roleByte reports whether c may appear after the first byte of a role name.
func roleByte(c byte) bool {
	if lowerAlnum(c) {
		return true
	}
	return c == '-'
}

// ValidAgentRules reports whether rules are the allow rules of a secret (AG-16): at most MaxAgentRules valid rules
// in strictly ascending order of their path patterns. None is valid (every request).
func ValidAgentRules(rules []AgentRule) bool {
	if len(rules) > MaxAgentRules {
		return false
	}
	for i := range rules {
		if !rules[i].ok() {
			return false
		}
		if i == 0 {
			continue
		}
		if rules[i-1].Path >= rules[i].Path {
			return false
		}
	}
	return true
}

// ok checks one allow rule: 1…len(AgentMethods) methods of AgentMethods in ascending order and a path pattern.
func (r *AgentRule) ok() bool {
	if len(r.Methods) == 0 {
		return false
	}
	for i, m := range r.Methods {
		if !contains(AgentMethods, m) {
			return false
		}
		if i == 0 {
			continue
		}
		if r.Methods[i-1] >= m {
			return false
		}
	}
	return ValidAgentPattern(r.Path)
}

// ValidAgentPattern reports whether p is a path pattern (AG-16): at most MaxAgentPath bytes, "/" followed by
// segments separated by "/". A segment is "*" (any one non-empty segment), "**" (any number of segments; only as
// the last), a literal of A-Z a-z 0-9 - . _ ~ : @ + , = other than "." and "..", or empty only as the last (a
// trailing slash, or "/" alone).
func ValidAgentPattern(p string) bool {
	if len(p) > MaxAgentPath {
		return false
	}
	rest, ok := strings.CutPrefix(p, "/")
	if !ok {
		return false
	}
	segs := strings.Split(rest, "/")
	for i, s := range segs {
		if !patternSegmentOK(s, i == len(segs)-1) {
			return false
		}
	}
	return true
}

// patternSegmentOK checks one segment of a path pattern; last tells whether it ends the pattern.
func patternSegmentOK(s string, last bool) bool {
	switch s {
	case "", "**":
		return last
	case "*":
		return true
	case ".", "..":
		return false
	}
	for _, c := range []byte(s) {
		if !pathLiteralByte(c) {
			return false
		}
	}
	return true
}

// pathLiteralByte reports whether c may appear in a literal segment of a path pattern: A-Z a-z 0-9 - . _ ~ : @ + , =
// (the unreserved characters of RFC 3986 and a few sub-delimiters that APIs use in paths).
func pathLiteralByte(c byte) bool {
	if lowerAlnum(c) {
		return true
	}
	if upperAlpha(c) {
		return true
	}
	return strings.IndexByte("-._~:@+,=", c) >= 0
}

// upperAlpha reports whether c is in A-Z.
func upperAlpha(c byte) bool {
	if c < 'A' {
		return false
	}
	return c <= 'Z'
}

// ValidAgentHosts reports whether hosts are 1…MaxAgentHosts destinations (AG-3) in strictly ascending order.
func ValidAgentHosts(hosts []string) bool {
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
	name, port, hasPort := strings.Cut(h, ":")
	if hasPort {
		if !portOK(port) {
			return false
		}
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
	n, err := strconv.ParseUint(p, 10, 16) // decimal digits only: no sign, no spaces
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
