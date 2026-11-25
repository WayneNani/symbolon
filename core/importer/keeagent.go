package importer

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf16"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// KeeAgent settings of KDBX entries and PuTTY key files (IE-14).

const (
	keeAgentSettings = "KeeAgent.settings"
	// maxKeeAgentSettings bounds the settings document.
	maxKeeAgentSettings = 64 << 10
	ppkPrefix           = "PuTTY-User-Key-File-"
)

type keeAgentXML struct {
	Allow       bool `xml:"AllowUseOfSshKey"`
	AddAtOpen   bool `xml:"AddAtDatabaseOpen"`
	Confirm     bool `xml:"UseConfirmConstraintWhenAdding"`
	Lifetime    bool `xml:"UseLifetimeConstraintWhenAdding"`
	Destination bool `xml:"UseDestinationConstraintWhenAdding"`
	Location    struct {
		SelectedType   string `xml:"SelectedType"`
		AttachmentName string `xml:"AttachmentName"`
	} `xml:"Location"`
}

// keeAgent returns the builder of an ssh-key item for an entry with KeeAgent settings whose key is an attachment
// of the entry, or nil (the entry is then mapped as usual; hints say why).
func (w *kdbxWalk) keeAgent(en *kdbxEntry, title string) *builder {
	s, ok := parseKeeAgent(en.detach(keeAgentSettings)) // no settings: nil, which does not parse
	if !ok {
		return nil
	}
	if !s.Allow {
		return nil
	}
	if s.Location.SelectedType != "attachment" {
		w.r.hint(title, HintKeyFile)
		return nil
	}
	key := en.detach(s.Location.AttachmentName)
	if key == nil {
		w.r.hint(title, HintKeeAgentNoKey)
		return nil
	}
	b := newBuilder(items.TypeSSHKey)
	b.title(title)
	if !w.sshKeyText(b, key, en.strs["Password"]) {
		en.bins = append(en.bins, Attachment{Name: clean(s.Location.AttachmentName), Data: key}) // kept as a file
		return nil
	}
	en.take("Password") // the key's passphrase; user name and URL become text fields with the other strings
	if s.Confirm {
		b.p.SSH = &items.SSHRules{Confirm: true}
	}
	w.keeAgentHints(title, s)
	return b
}

// keeAgentHints reports the settings that are device decisions (09 SA-7) or not imported.
func (w *kdbxWalk) keeAgentHints(title string, s *keeAgentXML) {
	if s.AddAtOpen {
		w.r.hint(title, HintLoad)
	}
	if s.Lifetime {
		w.r.hint(title, HintLifetime)
	}
	if s.Destination {
		w.r.hint(title, HintDestination)
	}
}

// sshKeyText sets the key fields of an ssh-key item from a key file: a PPK file is converted to the OpenSSH format
// (with the entry's password as its passphrase), OpenSSH and PEM text is kept with the password as passphrase.
// It reports whether a key was set.
func (w *kdbxWalk) sshKeyText(b *builder, key []byte, password string) bool {
	if !bytes.HasPrefix(key, []byte(ppkPrefix)) {
		b.field(items.KindSSHPrivateKey, "", string(key))
		b.field(items.KindPassphrase, "", password)
		return true
	}
	text, comment, err := ppkOpenSSH(key, []byte(password), w.o)
	if err != nil {
		w.r.partial(b.p.Title, SkipSSHKey)
		return false
	}
	b.field(items.KindSSHPrivateKey, "", text)
	b.field(items.KindText, "Comment", comment)
	return true
}

// detach removes an attachment of the entry by name and returns its data (nil if there is none).
func (en *kdbxEntry) detach(name string) []byte {
	for i, a := range en.bins {
		if a.Name == name {
			en.bins = append(en.bins[:i:i], en.bins[i+1:]...)
			return a.Data
		}
	}
	return nil
}

// parseKeeAgent reads the settings document (UTF-8 or UTF-16 with a byte order mark).
func parseKeeAgent(raw []byte) (*keeAgentXML, bool) {
	if len(raw) > maxKeeAgentSettings {
		return nil, false
	}
	dec := xml.NewDecoder(bytes.NewReader(utf8Of(raw)))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // already UTF-8
	var s keeAgentXML
	if dec.Decode(&s) != nil {
		return nil, false
	}
	return &s, true
}

// utf8Of converts UTF-16 with a byte order mark to UTF-8 and drops a UTF-8 byte order mark.
func utf8Of(b []byte) []byte {
	switch {
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		return utf16To8(b[2:], false)
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		return utf16To8(b[2:], true)
	}
	return bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
}

func utf16To8(b []byte, bigEndian bool) []byte {
	u := make([]uint16, len(b)/2)
	for i := range u {
		lo, hi := b[2*i], b[2*i+1]
		if bigEndian {
			lo, hi = hi, lo
		}
		u[i] = uint16(lo) | uint16(hi)<<8
	}
	return []byte(string(utf16.Decode(u)))
}

// ppkOpenSSH opens a PuTTY key file and returns the key in the OpenSSH format and its comment. The Argon2 cost of a
// version 3 file is checked against the limits first (IE-7).
func ppkOpenSSH(data, passphrase []byte, o *Options) (string, string, error) {
	f, err := crypto.ParsePPK(data)
	if err != nil {
		return "", "", ErrFormat
	}
	if f.Encrypted() {
		if len(passphrase) == 0 {
			return "", "", ErrNeedPassword
		}
	}
	if p := f.KDF(); p != nil {
		if err := kdfError(p.Check()); err != nil {
			return "", "", err
		}
		if err := argonAllowed(p, o); err != nil {
			return "", "", err
		}
	}
	k, err := f.Open(passphrase)
	switch {
	case err == nil:
	case errors.Is(err, crypto.ErrSSHPassphrase):
		return "", "", ErrPassword
	default:
		return "", "", ErrFormat
	}
	comment := clean(f.Comment())
	return k.MarshalOpenSSH(comment, nil), comment, nil
}

// parsePPK imports one PuTTY key file as an ssh-key item (IE-14).
func parsePPK(data []byte, o *Options, r *Result) error {
	text, comment, err := ppkOpenSSH(data, o.Password, o)
	if err != nil {
		return err
	}
	b := newBuilder(items.TypeSSHKey)
	b.title(labelOr(comment, "PuTTY key"))
	b.field(items.KindSSHPrivateKey, "", text)
	b.finish(r)
	return nil
}

// trimKey normalises key text: surrounding white space removed, one final newline.
func trimKey(s string) string { return strings.TrimSpace(s) + "\n" }
