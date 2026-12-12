package sshagent

import (
	"bytes"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Local is the device's own setting for a loaded key (SA-7). The zero value is the strict default of SA-8:
// confirmation per use, no forwarding, no SHA-1, no SSHSIG namespace, unrestricted destinations.
type Local struct {
	NoConfirm  bool
	Forwarding bool
	SHA1       bool
	Namespaces []string
	Hosts      []items.SSHHostRule
}

// Policy is the effective policy of a loaded key (SA-6).
type Policy struct {
	Confirm    bool
	Forwarding bool
	SHA1       bool
	Namespaces []string
	// Restricted is set when the device or the item names destinations; Hosts are the allowed ones (possibly none).
	Restricted bool
	Hosts      []items.SSHHostRule
}

// Effective combines the device setting and the rules of the item (SA-6). The item can only tighten: it can force
// a confirmation and narrow namespaces and destinations; forwarding and SHA-1 come from the device alone.
func Effective(l Local, r items.SSHRules) Policy {
	p := Policy{Confirm: true, Forwarding: l.Forwarding, SHA1: l.SHA1, Namespaces: l.Namespaces}
	if l.NoConfirm {
		p.Confirm = r.Confirm
	}
	if len(r.Namespaces) > 0 {
		p.Namespaces = intersect(l.Namespaces, r.Namespaces)
	}
	p.Hosts, p.Restricted = destinations(l.Hosts, r.Hosts)
	return p
}

// intersect returns the elements of a that are also in b.
func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// destinations combines the destination lists of device and item: both → intersection, one → that one, none →
// unrestricted.
func destinations(local, item []items.SSHHostRule) ([]items.SSHHostRule, bool) {
	if len(item) == 0 {
		return local, len(local) > 0
	}
	if len(local) == 0 {
		return item, true
	}
	var out []items.SSHHostRule
	for _, h := range local {
		if hostListed(item, h) {
			out = append(out, h)
		}
	}
	return out, true
}

// hostListed reports whether list contains the rule h (same key and kind).
func hostListed(list []items.SSHHostRule, h items.SSHHostRule) bool {
	for _, x := range list {
		if x.CA != h.CA {
			continue
		}
		if bytes.Equal(x.Key, h.Key) {
			return true
		}
	}
	return false
}

// hostAllowed reports whether a verified host matches a rule: its key (rule without CA) or the CA of its host
// certificate (rule with CA).
func hostAllowed(rules []items.SSHHostRule, h crypto.SSHHost) bool {
	for _, r := range rules {
		if r.CA {
			if bytes.Equal(r.Key, h.CA) {
				return true
			}
			continue
		}
		if bytes.Equal(r.Key, h.Key) {
			return true
		}
	}
	return false
}

// RSA flags of SSH_AGENTC_SIGN_REQUEST (draft-ietf-sshm-ssh-agent).
const (
	flagRSASHA256 = 2
	flagRSASHA512 = 4
	flagsKnown    = flagRSASHA256 | flagRSASHA512
)

// algorithm selects the signature algorithm of a request (SA-15): unknown flag bits are refused; an Ed25519
// certificate signs with ssh-ed25519 (SA-26); for RSA, flag 2 selects rsa-sha2-256, else flag 4 rsa-sha2-512, else
// ssh-rsa (SHA-1) only if the device allows it.
func algorithm(keyType string, flags uint32, sha1 bool) (string, bool) {
	if flags&^flagsKnown != 0 {
		return "", false
	}
	if keyType == crypto.SSHTypeEd25519Cert {
		return crypto.SSHTypeEd25519, true // SA-26: the certified key signs
	}
	if keyType != crypto.SSHTypeRSA {
		return keyType, true
	}
	if flags&flagRSASHA256 != 0 {
		return crypto.SSHAlgRSASHA256, true
	}
	if flags&flagRSASHA512 != 0 {
		return crypto.SSHAlgRSASHA512, true
	}
	return crypto.SSHTypeRSA, sha1
}

// MaxComment bounds the comment of an identity (SA-16).
const MaxComment = 128

// CommentOK reports whether a key comment may be shown to every local process (SA-16): printable ASCII of at most
// 128 bytes.
func CommentOK(c string) bool {
	if len(c) > MaxComment {
		return false
	}
	for i := range len(c) {
		if !printable(c[i]) {
			return false
		}
	}
	return true
}

func printable(c byte) bool {
	if c < 0x20 {
		return false
	}
	return c < 0x7f
}

// identityComment returns the comment of an identity: the key comment if CommentOK, else the fingerprint (SA-16).
func identityComment(comment, fingerprint string) string {
	if comment == "" {
		return fingerprint
	}
	if !CommentOK(comment) {
		return fingerprint
	}
	return comment
}
