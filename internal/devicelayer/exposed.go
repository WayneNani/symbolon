package devicelayer

import (
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Exposed is an item that somebody who lost access to its vault could read (05 §9 step 3). Title and Type are empty for an
// item outside the schema of this client (04 IT-13).
type Exposed struct {
	Title string      `json:"t,omitempty"`
	Type  string      `json:"y,omitempty"`
	SSH   SSHExposure `json:"s,omitzero"`
}

// Exposed names the items of a vault that somebody who lost access could read, sorted by title: those in the trash, too, but
// no records and agents, which hold no secret.
func (s *Session) Exposed(vault logs.ID, ids []items.ID) []Exposed {
	out := []Exposed{}
	for _, id := range ids {
		rev, err := s.Eng.Open(vault, logs.ID(id))
		if err != nil {
			continue
		}
		p, _ := rev.Plain() // nil outside the schema
		if e, ok := exposed(p); ok {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b Exposed) int { return strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)) })
	return out
}

func exposed(p *items.Plain) (Exposed, bool) {
	if p == nil {
		return Exposed{}, true
	}
	return Exposed{Title: p.Title, Type: p.Type, SSH: SSHExposed(p)}, !p.IsTombstone() && p.Type != items.TypeAgent && !IsRecord(p)
}

// SSHExposure names an SSH key that somebody who lost access could read (09 SA-17). A revocation does not invalidate a
// copy of the key: only a new key does, and removing Line from every authorized_keys. All fields are empty if the item has
// no readable key.
type SSHExposure struct {
	Type        string `json:"y,omitempty"`
	Fingerprint string `json:"f,omitempty"`
	// Line is the authorized_keys line to remove.
	Line string `json:"l,omitempty"`
	// Checked: the values come from the private key (SA-5), not from the public key field beside a key whose passphrase is
	// not stored.
	Checked bool `json:"c,omitempty"`
}

// SSHExposed describes the key of an ssh-key item, also of one in the trash.
func SSHExposed(p *items.Plain) SSHExposure {
	q := *p
	q.Trashed = 0
	if k, err := q.SSHKey(); err == nil {
		return SSHExposure{Type: k.Key.Type(), Fingerprint: k.Key.Fingerprint(), Line: k.Key.AuthorizedKey(k.Comment), Checked: true}
	}
	i := slices.IndexFunc(p.Fields, func(f items.Field) bool { return f.Kind == items.KindSSHPublicKey })
	if i < 0 {
		return SSHExposure{}
	}
	line := p.Fields[i].Value
	blob, _, err := crypto.ParseSSHAuthorizedKey(line)
	if err != nil {
		return SSHExposure{}
	}
	fp, _ := crypto.SSHFingerprint(blob) // ParseSSHAuthorizedKey accepted the same blob
	typ, _, _ := strings.Cut(line, " ")
	return SSHExposure{Type: typ, Fingerprint: fp, Line: line}
}
