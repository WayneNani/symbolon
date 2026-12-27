package items

import (
	"bytes"
	"strconv"

	"github.com/WayneNani/symbolon/core/cbor"
)

// Diff of two item plaintexts (spec 04 HI-6, HI-7), computed only on the client.

// Kinds of a Change.
const (
	Added   = "added"
	Removed = "removed"
	Changed = "changed"
)

// Change is one difference between two plaintexts. Path names the value: "type", "title", "url", "field:<label or
// kind>", "notes", "totp", "passkey", "signin:<kind>", "ssh", "agent", "tag", "attachment" or "trashed". Old and New are display strings
// (empty when absent; always empty for "totp", "passkey", "ssh" and "agent", which are compared as a whole). Secret marks values that a front end
// shows only after an explicit reveal (HI-7). A Change holds secrets and prints as crypto.Redacted.
type Change struct {
	redacted
	Path   string
	Kind   string
	Secret bool
	Old    string
	New    string
}

// SecretKind reports whether values of a field kind are concealed until revealed (HI-6): hidden, password, pin,
// card-number, card-cvv, ssh-private-key, passphrase, api-key and api-secret.
func SecretKind(kind string) bool {
	switch kind {
	case KindHidden, KindPassword, KindPIN, KindCardNumber, KindCardCVV, KindSSHPrivateKey, KindPassphrase,
		KindAPIKey, KindAPISecret:
		return true
	}
	return false
}

// Diff returns the changes from a to b in the order type, title, URLs, fields, notes, TOTP, passkey, ways to sign in, SSH
// agent rules, agent record, tags, attachments, trash marker. Everything a user can change is in it: TestDiffComplete
// finds a part of Plain that is missing here. Lists of URLs, ways and tags are compared as sets; fields are matched by kind, label and
// occurrence; attachments by id (AT-4: an id never changes its content).
func Diff(a, b *Plain) []Change {
	var out []Change
	out = append(out, scalar("type", false, a.Type, b.Type)...)
	out = append(out, scalar("title", false, a.Title, b.Title)...)
	out = append(out, list("url", a.URLs, b.URLs)...)
	out = append(out, fieldChanges(a.Fields, b.Fields)...)
	out = append(out, scalar("notes", true, a.Notes, b.Notes)...)
	out = append(out, opaque("totp", encodeTOTP(a.TOTP), encodeTOTP(b.TOTP))...)
	out = append(out, opaque("passkey", encodePasskey(a.Passkey), encodePasskey(b.Passkey))...)
	out = append(out, signInChanges(a.SignIn, b.SignIn)...)
	out = append(out, opaque("ssh", encodeSSH(a.SSH), encodeSSH(b.SSH))...)
	out = append(out, opaque("agent", encodeAgent(a.Agent), encodeAgent(b.Agent))...)
	out = append(out, list("tag", a.Tags, b.Tags)...)
	out = append(out, attachmentChanges(a.Attachments, b.Attachments)...)
	out = append(out, scalar("trashed", false, unixText(a.Trashed), unixText(b.Trashed))...)
	return out
}

// scalar compares an optional text value; "" means absent.
func scalar(path string, secret bool, old, cur string) []Change {
	if old == cur {
		return nil
	}
	if old == "" {
		return []Change{{Path: path, Kind: Added, Secret: secret, New: cur}}
	}
	if cur == "" {
		return []Change{{Path: path, Kind: Removed, Secret: secret, Old: old}}
	}
	return []Change{{Path: path, Kind: Changed, Secret: secret, Old: old, New: cur}}
}

// list compares two lists of non-secret texts as sets.
func list(path string, old, cur []string) []Change {
	var out []Change
	for _, x := range old {
		if !contains(cur, x) {
			out = append(out, Change{Path: path, Kind: Removed, Old: x})
		}
	}
	for _, x := range cur {
		if !contains(old, x) {
			out = append(out, Change{Path: path, Kind: Added, New: x})
		}
	}
	return out
}

// opaque compares two encoded structures (nil = absent) that are secret or too large to show, without display values.
func opaque(path string, old, cur []byte) []Change {
	if bytes.Equal(old, cur) {
		return nil
	}
	if old == nil {
		return []Change{{Path: path, Kind: Added, Secret: true}}
	}
	if cur == nil {
		return []Change{{Path: path, Kind: Removed, Secret: true}}
	}
	return []Change{{Path: path, Kind: Changed, Secret: true}}
}

func encodeTOTP(t *TOTP) []byte {
	if t == nil {
		return nil
	}
	return must(cbor.Marshal(t))
}

func encodePasskey(k *Passkey) []byte {
	if k == nil {
		return nil
	}
	return must(cbor.Marshal(k))
}

func encodeSSH(r *SSHRules) []byte {
	if r == nil {
		return nil
	}
	return must(cbor.Marshal(r))
}

func encodeAgent(r *AgentRecord) []byte {
	if r == nil {
		return nil
	}
	return must(cbor.Marshal(r))
}

// unixText formats a trash time; 0 (live) is absent.
func unixText(t uint64) string {
	if t == 0 {
		return ""
	}
	return strconv.FormatUint(t, 10)
}

// fieldKey identifies a field across revisions: kind, label and the occurrence of that pair.
type fieldKey struct {
	kind, label string
	n           int
}

// indexFields returns the keys of fields in order and their values.
func indexFields(fields []Field) ([]fieldKey, map[fieldKey]string) {
	keys := make([]fieldKey, 0, len(fields))
	values := make(map[fieldKey]string, len(fields))
	seen := map[fieldKey]int{}
	for _, f := range fields {
		base := fieldKey{kind: f.Kind, label: f.Label}
		k := fieldKey{kind: f.Kind, label: f.Label, n: seen[base]}
		seen[base]++
		keys = append(keys, k)
		values[k] = f.Value
	}
	return keys, values
}

// fieldPath names a field by its label, or by its kind without one.
func fieldPath(k fieldKey) string {
	if k.label != "" {
		return "field:" + k.label
	}
	return "field:" + k.kind
}

// fieldChanges compares the fields of two revisions.
func fieldChanges(old, cur []Field) []Change {
	oldKeys, oldValues := indexFields(old)
	curKeys, curValues := indexFields(cur)
	var out []Change
	for _, k := range oldKeys {
		c := Change{Path: fieldPath(k), Secret: SecretKind(k.kind), Old: oldValues[k]}
		v, ok := curValues[k]
		if !ok {
			c.Kind = Removed
			out = append(out, c)
			continue
		}
		if v != c.Old {
			c.Kind, c.New = Changed, v
			out = append(out, c)
		}
	}
	for _, k := range curKeys {
		if _, ok := oldValues[k]; !ok {
			out = append(out, Change{Path: fieldPath(k), Kind: Added, Secret: SecretKind(k.kind), New: curValues[k]})
		}
	}
	return out
}

// hasAttachment reports whether list holds an attachment with id.
func hasAttachment(list []AttachmentRef, id ID) bool {
	for i := range list {
		if list[i].ID == id {
			return true
		}
	}
	return false
}

// attachmentText describes an attachment for a diff: name and exact length.
func attachmentText(a *AttachmentRef) string {
	return a.Name + " (" + strconv.FormatUint(a.Length, 10) + " bytes)"
}

// attachmentChanges compares attachments by id.
func attachmentChanges(old, cur []AttachmentRef) []Change {
	var out []Change
	for i := range old {
		if !hasAttachment(cur, old[i].ID) {
			out = append(out, Change{Path: "attachment", Kind: Removed, Old: attachmentText(&old[i])})
		}
	}
	for i := range cur {
		if !hasAttachment(old, cur[i].ID) {
			out = append(out, Change{Path: "attachment", Kind: Added, New: attachmentText(&cur[i])})
		}
	}
	return out
}
