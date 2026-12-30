package devicelayer

import (
	"context"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Names of the own devices and security keys (05 SH-8a). The account log holds the name that an authority was added with, and
// that one never changes. A name the user gives later is a record in the personal vault: display data that any own device can
// write. Clients therefore show the name of the log beside it, above all before a removal.

// AuthorityName is name as a device or security key can have it; ok is false for none, or one that is too long.
func AuthorityName(name string) (_ string, ok bool) {
	name = norm.NFC.String(strings.TrimSpace(name))
	return name, name != "" && len(name) <= account.MaxName
}

// RenameAuthority records the name of an own device or security key; name comes from AuthorityName.
func (s *Session) RenameAuthority(ctx context.Context, id logs.ID, name string) error {
	p := NewRecord(TagAuthority, name, map[string]string{LabelAuthority: id.String()})
	records := map[logs.ID]*items.Plain{}
	for item := range s.personalRecords(TagAuthority, LabelAuthority, id) {
		records[item] = p
	}
	if len(records) == 0 {
		records[logs.NewID()] = p
	}
	return s.putRecords(ctx, records)
}
