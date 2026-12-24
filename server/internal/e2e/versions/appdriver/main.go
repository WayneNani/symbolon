// Command appdriver runs the backend of the desktop app (internal/vaultapp) without a window, for the version tests in
// the directory above: one process is one start of the app. It is built from this file in the current tree and in the
// trees of older states (scripts/versions.sh copies it there), so it uses only what every tested state has. It is
// never shipped.
//
// Usage: appdriver <data directory> <command>, the answer is one JSON document on stdout:
//
//	pair <server> <handle> <name>   pairs a device: prints the code, then waits for the other device
//	read                            unlocks, syncs and prints everything the UI could show
//	add <title> <password>          unlocks and adds a login to the personal vault
//	edit <title> <password>         unlocks and gives the login of that title a new password
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// answer is what a command prints. Error is the error code of the bindings, Items maps a title to its values.
type answer struct {
	Error  string              `json:"error,omitempty"`
	Code   string              `json:"code,omitempty"`
	Sync   vaultapp.SyncStatus `json:"sync"`
	Vaults []string            `json:"vaults,omitempty"`
	Items  map[string][]string `json:"items,omitempty"`
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: appdriver <data directory> <command> [arguments]")
		os.Exit(2)
	}
	dir := os.Args[1]
	b := vaultapp.NewBindings(vaultapp.New(vaultapp.Config{Dir: dir, Store: keystore.File{Dir: dir},
		Net: vaultapp.NewClientConnector(nil), Platform: "linux"}))
	var a answer
	err := run(b, &a, os.Args[2], os.Args[3:])
	if err != nil {
		a.Error = err.Error()
	}
	out, err := json.Marshal(a)
	if err != nil {
		panic(err)
	}
	_, _ = fmt.Fprintln(os.Stdout, string(out))
	if a.Error != "" {
		os.Exit(1)
	}
}

func run(b *vaultapp.Bindings, a *answer, cmd string, args []string) error {
	switch {
	case cmd == "pair" && len(args) == 3:
		code, err := b.StartPairing(vaultapp.PairingRequest{Server: args[0], Handle: args[1], DeviceName: args[2]})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(os.Stdout, code.Code)
		if err := b.AwaitPairing(); err != nil {
			return err
		}
		return read(b, a)
	case cmd == "read" && len(args) == 0:
		if err := b.Unlock(); err != nil {
			return err
		}
		return read(b, a)
	case cmd == "add" && len(args) == 2:
		if err := b.Unlock(); err != nil {
			return err
		}
		ov, err := b.GetOverview()
		if err != nil {
			return err
		}
		if _, err := b.CreateItem(ov.Vaults[0].ID, login(args)); err != nil {
			return err
		}
		return read(b, a)
	case cmd == "edit" && len(args) == 2:
		if err := b.Unlock(); err != nil {
			return err
		}
		items, err := b.ListItems(vaultapp.ListQuery{Scope: vaultapp.ListScope{Kind: "all"}})
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.Title == args[0] {
				if err := b.UpdateItem(it.ID, login(args)); err != nil {
					return err
				}
				return read(b, a)
			}
		}
		return errors.New("no such item")
	}
	return errors.New("usage")
}

// login is a login with the title and password of args.
func login(args []string) vaultapp.ItemDraft {
	pw := args[1]
	return vaultapp.ItemDraft{Type: "login", Title: args[0], Fields: []vaultapp.DraftField{{Kind: "password", Value: &pw}}}
}

// read fills a with the state of the last sync, the vaults and every item with every value revealed.
func read(b *vaultapp.Bindings, a *answer) error {
	var err error
	if a.Sync, err = b.SyncNow(); err != nil {
		return err
	}
	ov, err := b.GetOverview()
	if err != nil {
		return err
	}
	for _, v := range ov.Vaults {
		a.Vaults = append(a.Vaults, v.Name)
	}
	items, err := b.ListItems(vaultapp.ListQuery{Scope: vaultapp.ListScope{Kind: "all"}})
	if err != nil {
		return err
	}
	a.Items = map[string][]string{}
	for _, it := range items {
		d, err := b.GetItem(it.ID)
		if err != nil {
			return err
		}
		values := []string{}
		for _, f := range d.Fields {
			v := ""
			if f.Value != nil {
				v = *f.Value
			} else if v, err = b.RevealField(it.ID, f.ID); err != nil {
				return err
			}
			values = append(values, f.Kind+"="+v)
		}
		if d.Notes != nil {
			values = append(values, "notes="+*d.Notes)
		}
		for _, at := range d.Attachments {
			values = append(values, "attachment="+at.Name)
		}
		a.Items[d.Title] = values
	}
	return nil
}
