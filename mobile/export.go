package mobile

import "strings"

// Backup is a written encrypted backup (05 EX-3): the Code that opens it, shown once and stored nowhere, and the names of the
// vaults that are not in it, one per line.
type Backup struct {
	Code string
	Left string
}

// Backup writes the encrypted backup of all vaults into the document open as fd (write), which it closes, after the device
// asked for the user. On an error the document may hold a part: the app deletes the document it created.
func (x *App) Backup(fd int) (*Backup, error) {
	f, err := fileOf(fd, "backup")
	if err != nil {
		return nil, err
	}
	r, err := x.m.Backup(f)
	if err != nil {
		return nil, err
	}
	return &Backup{Code: r.Code, Left: strings.Join(r.Left, "\n")}, nil
}

// GenerateSSHKey makes a new key of a kind ("ed25519", "ecdsa" or "rsa") as an item of a vault and returns the item's id.
func (x *App) GenerateSSHKey(vaultID, title, comment, kind string) (string, error) {
	return x.b.GenerateSshKey(vaultID, title, comment, kind)
}
