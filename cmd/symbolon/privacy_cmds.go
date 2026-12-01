package main

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Account deletion, data export and the audit view (spec/05 §15, AP 2.9).

const accountUsage = "delete | export --out FILE [--plaintext] | export --open FILE --out FILE"

// cmdAccount: account delete | export.
func cmdAccount(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr("account %s", accountUsage)
	}
	switch args[0] {
	case "delete":
		return accountDelete(ctx, e, args[1:])
	case "export":
		return accountExport(ctx, e, args[1:])
	}
	return usageErr("account %s", accountUsage)
}

// accountDelete deletes the account at the server (05 §15.1): the user types the handle, the device authority signs
// the request (AD-1); afterwards the data directory is removed (AD-8).
func accountDelete(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "account delete", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("account delete takes no arguments")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "This deletes the account %s at %s irreversibly: its devices, recovery codes, machines, share\n"+
		"links and every vault only it can open. Shared vaults keep what it wrote for their other members.\n"+
		"Export first if you want to keep your data: symbolon account export --out FILE\n", x.f.Handle, x.f.Server)
	typed, err := e.line("Type the account handle to delete it: ")
	if err != nil {
		return err
	}
	if typed != x.f.Handle {
		return cliError("the handle does not match; nothing was deleted")
	}
	blockers, err := x.conn.DeleteAccount(ctx, typed)
	if errors.Is(err, client.ErrBlocked) {
		for _, b := range blockers {
			what, name := "vault", x.vaultName(b.ID)
			if b.Org {
				what, name = "org", x.orgName(b.ID)
			}
			fmt.Fprintf(e.stderr, "You are the only admin of %s %s (%d other members).\n", what, name, b.Members)
		}
		return cliError("the account is the only admin or owner of a shared vault or org; hand it over " +
			"(share --role admin, org role … owner) or remove the other members first; nothing was deleted")
	}
	if err != nil {
		return err
	}
	if err := x.h.remove(); err != nil {
		return fmt.Errorf("the account is deleted, but the local data in %s could not be removed: %w", x.h.dir, err)
	}
	if err := deletePlatformSecret(ctx, e, x.f); err != nil {
		fmtNotice(e, "the device key in the Secret Service could not be removed: "+describe(err))
	}
	fmt.Fprintf(e.stdout, "Account %s deleted. The local data of this device was removed.\n", typed)
	return nil
}

// remove deletes the files of the data directory and the directory itself if nothing else is left in it.
func (h *home) remove() error {
	for _, name := range []string{fileDevice, filePlatform, fileJournal, dirSync, dirMachine} {
		if err := os.RemoveAll(filepath.Join(h.dir, name)); err != nil {
			return err
		}
	}
	_ = os.Remove(h.dir) // stays when it holds other files
	return nil
}

// Export (05 §15.2 EX-2…EX-4).

const (
	exportKind    = "symbolon-export"
	exportVersion = 1
	exportLabel   = "export"
	exportKeyInfo = "export-key"
	// maxExport bounds what --open reads of a file; a longer file is cut there and fails to decode.
	maxExport = 256 << 20
)

// exportFile is the encrypted container (EX-3).
type exportFile struct {
	V       uint64 `cbor:"v"`
	Kind    string `cbor:"kind"`
	Created uint64 `cbor:"created"`
	Sealed  []byte `cbor:"sealed"`
}

// exportAD is the associated data of the sealed export.
type exportAD struct {
	V       uint64 `cbor:"v"`
	Created uint64 `cbor:"created"`
}

type exportDoc struct {
	Format     string          `json:"format"`
	Version    int             `json:"version"`
	Created    string          `json:"created"`
	Server     string          `json:"server"`
	Account    exportAccount   `json:"account"`
	Vaults     []exportVault   `json:"vaults"`
	ServerData json.RawMessage `json:"server_data"`
}

type exportAccount struct {
	ID          string `json:"id"`
	Handle      string `json:"handle"`
	Fingerprint string `json:"fingerprint"`
}

type exportVault struct {
	ID    string       `json:"id"`
	Kind  string       `json:"kind"`
	Name  string       `json:"name"`
	Items []exportItem `json:"items"`
}

type exportItem struct {
	ID          string             `json:"id"`
	Rev         uint64             `json:"rev"`
	Type        string             `json:"type"`
	Title       string             `json:"title,omitempty"`
	URLs        []string           `json:"urls,omitempty"`
	Fields      []exportField      `json:"fields,omitempty"`
	Notes       string             `json:"notes,omitempty"`
	TOTP        *exportTOTP        `json:"totp,omitempty"`
	Passkey     *exportPasskey     `json:"passkey,omitempty"`
	Tags        []string           `json:"tags,omitempty"`
	Attachments []exportAttachment `json:"attachments,omitempty"`
	// Trashed is the Unix time the item was moved to the trash (spec/04 TR-1); absent for live items.
	Trashed uint64 `json:"trashed,omitempty"`
	// PwChanged is the Unix time of the last password change of a login item (spec/04 IT-14); absent when unknown.
	PwChanged uint64 `json:"pw_changed,omitempty"`
}

type exportField struct {
	Kind  string `json:"kind"`
	Label string `json:"label,omitempty"`
	Value string `json:"value"`
}

type exportTOTP struct {
	Secret    string `json:"secret"` // base32 without padding, as in otpauth URIs
	Algorithm string `json:"algorithm,omitempty"`
	Digits    uint64 `json:"digits,omitempty"`
	Period    uint64 `json:"period,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	Account   string `json:"account,omitempty"`
}

type exportPasskey struct {
	CredentialID string `json:"credential_id"` // base64url without padding
	RPID         string `json:"rp_id"`
	UserHandle   string `json:"user_handle"`
	UserName     string `json:"user_name,omitempty"`
	PrivateKey   string `json:"private_key"`
	Counter      uint64 `json:"counter,omitempty"`
}

type exportAttachment struct {
	Name      string `json:"name"`
	MediaType string `json:"media_type"`
	Length    uint64 `json:"length"`
}

var b64 = base64.RawURLEncoding

// accountExport writes the client export: encrypted under a fresh export code by default, in clear only after an
// explicit confirmation; --open decrypts an encrypted export.
func accountExport(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "account export", "--out FILE [--plaintext] | --open FILE --out FILE")
	out := fs.String("out", "", "file to write (created with mode 0600, never overwritten)")
	plaintext := fs.Bool("plaintext", false, "write the export unencrypted (every secret in clear)")
	open := fs.String("open", "", "decrypt this encrypted export (asks for its export code)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("account export takes no arguments besides its flags")
	}
	if *out == "" {
		return usageErr("account export needs --out")
	}
	if *open != "" {
		return openExport(e, *open, *out)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	doc, err := x.buildExport(ctx)
	if err != nil {
		return err
	}
	if *plaintext {
		fmt.Fprintln(e.stderr, "WARNING: the plaintext export contains every password, key and note in clear. Anyone "+
			"who reads the file has them.")
		typed, err := e.line(`Type "plaintext" to write it anyway: `)
		if err != nil {
			return err
		}
		if typed != "plaintext" {
			return cliError("not confirmed; nothing was written")
		}
		if err := writeNew(*out, doc); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Wrote the plaintext export to %s.\n", *out)
		return nil
	}
	code := crypto.GenerateCode()
	text, err := crypto.FormatCode(code)
	invariant(err) // a generated code always formats
	created := e.clock()
	sealed := sealExport(code, created, doc)
	if err := writeNew(*out, sealed); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Wrote the encrypted export to %s.\nExport code (shown only once; without it the file "+
		"cannot be opened):\n  %s\nOpen it with: symbolon account export --open %s --out FILE\n", *out, text, *out)
	return nil
}

// exportKey derives the key of an export from its code (EX-3).
func exportKey(code crypto.Secret) crypto.Secret {
	k, err := crypto.HKDF(code, nil, crypto.Label(exportKeyInfo), crypto.KeySize)
	invariant(err) // a fixed length within the HKDF limits
	return k
}

// sealExport returns the encrypted container of an export.
func sealExport(code crypto.Secret, created uint64, doc []byte) []byte {
	ad, err := cbor.Marshal(exportAD{V: exportVersion, Created: created})
	invariant(err)
	sealed, err := crypto.CAEADSeal(exportKey(code), exportLabel, ad, doc)
	invariant(err) // a 32-byte key never fails
	b, err := cbor.Marshal(exportFile{V: exportVersion, Kind: exportKind, Created: created, Sealed: sealed})
	invariant(err)
	return b
}

// openExport decrypts an encrypted export with the code the user types and writes the JSON.
func openExport(e *env, in, out string) error {
	f, err := os.Open(in) //nolint:gosec // G304: the user names the file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxExport))
	if err != nil {
		return err
	}
	var file exportFile
	if err := cbor.Unmarshal(raw, &file); err != nil {
		return cliError("the file is not an encrypted Symbolon export")
	}
	if file.Kind != exportKind {
		return cliError("the file is not an encrypted Symbolon export")
	}
	if file.V != exportVersion {
		return cliError("the export has an unsupported version")
	}
	typed, err := e.secret("Export code: ")
	if err != nil {
		return err
	}
	code, err := crypto.ParseCode(typed)
	if err != nil {
		return cliError("that is not a valid export code (" + describe(err) + ")")
	}
	ad, err := cbor.Marshal(exportAD{V: file.V, Created: file.Created})
	invariant(err)
	doc, err := crypto.CAEADOpen(exportKey(code), exportLabel, ad, file.Sealed)
	if err != nil {
		return cliError("the code does not open this export")
	}
	if err := writeNew(out, doc); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Wrote the decrypted export to %s. It contains every secret in clear.\n", out)
	return nil
}

// writeNew creates a file with mode 0600 and writes b; an existing file is never overwritten.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the user names the file
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

// buildExport collects every vault the device can open and the server's metadata export (EX-1, EX-2) as JSON.
func (x *device) buildExport(ctx context.Context) ([]byte, error) {
	server, err := x.conn.ExportServerData(ctx)
	if err != nil {
		return nil, err
	}
	l := x.d.Log()
	doc := exportDoc{Format: exportKind, Version: exportVersion, Created: x.e.now().UTC().Format(time.RFC3339),
		Server: x.f.Server, Account: exportAccount{ID: l.Account().String(), Handle: x.f.Handle,
			Fingerprint: crypto.Fingerprint(l.GenesisKid())}, ServerData: server}
	dir, err := x.directory()
	if err != nil {
		return nil, err
	}
	ids := append([]logs.ID{x.personal()}, dirIDs(dir)...)
	for _, v := range x.shared {
		if !containsID(ids, v) {
			ids = append(ids, v)
		}
	}
	for _, v := range ids {
		if why := x.exportBlocked(v); why != "" {
			fmtNotice(x.e, fmt.Sprintf("vault %s is left out of the export: %s (13 PO-6)", x.vaultName(v), why))
			continue
		}
		es, err := x.entries(v)
		if err != nil {
			return nil, err
		}
		ev := exportVault{ID: v.String(), Kind: string(x.eng.VaultLog(v).Kind()), Name: x.vaultName(v), Items: []exportItem{}}
		for _, en := range es {
			if en.plain != nil && en.plain.IsTombstone() {
				continue
			}
			ev.Items = append(ev.Items, exportOf(en))
		}
		doc.Vaults = append(doc.Vaults, ev)
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	invariant(err) // strings, numbers and valid raw JSON
	return b, nil
}

func containsID(ids []logs.ID, id logs.ID) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// exportOf converts an item for the export; an item outside the schema is listed as "unsupported" (IT-13).
func exportOf(en entry) exportItem {
	it := exportItem{ID: en.id.String(), Rev: en.rev, Type: "unsupported"}
	p := en.plain
	if p == nil {
		return it
	}
	it.Type, it.Title, it.URLs, it.Notes, it.Tags, it.Trashed, it.PwChanged = p.Type, p.Title, p.URLs, p.Notes, p.Tags,
		p.Trashed, p.PwChanged
	for _, f := range p.Fields {
		it.Fields = append(it.Fields, exportField{Kind: f.Kind, Label: f.Label, Value: f.Value})
	}
	if t := p.TOTP; t != nil {
		it.TOTP = &exportTOTP{Secret: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(t.Secret),
			Algorithm: t.Algorithm, Digits: t.Digits, Period: t.Period, Issuer: t.Issuer, Account: t.Account}
	}
	if k := p.Passkey; k != nil {
		it.Passkey = &exportPasskey{CredentialID: b64.EncodeToString(k.CredentialID), RPID: k.RPID,
			UserHandle: b64.EncodeToString(k.UserHandle), UserName: k.UserName, PrivateKey: b64.EncodeToString(k.PrivateKey),
			Counter: k.Counter}
	}
	for _, a := range p.Attachments {
		it.Attachments = append(it.Attachments, exportAttachment{Name: a.Name, MediaType: a.MediaType, Length: a.Length})
	}
	return it
}

// Audit view (05 §15.3 AU-4).

// vaultAudit prints the access records of a vault, newest first, as the server reports them.
func (x *device) vaultAudit(ctx context.Context, name string, limit int) error {
	if limit < 1 {
		return usageErr("--limit must be at least 1")
	}
	v, err := x.resolveVault(name)
	if err != nil {
		return err
	}
	recs, err := x.conn.VaultAudit(ctx, v, limit)
	if errors.Is(err, sync.ErrForbidden) {
		return fmt.Errorf("only the admins of a vault see its access records: %w", err)
	}
	if err != nil {
		return err
	}
	titles := map[logs.ID]string{}
	es, _ := x.entries(v) // titles are a convenience; ids are shown without them
	for _, en := range es {
		if en.plain != nil {
			titles[en.id] = en.plain.Title
		}
	}
	fmt.Fprintf(x.e.stdout, "Access records of vault %s, newest first, as the server reports them (not verifiable):\n",
		x.vaultName(v))
	for _, r := range recs {
		fmt.Fprintln(x.e.stdout, auditLine(r, titles, x.accountName(r.Account)))
	}
	if len(recs) == 0 {
		fmt.Fprintln(x.e.stdout, "  (none)")
	}
	return nil
}

// auditLine formats one record: time, who (the account's name, or the machine), from which authority, what.
func auditLine(r client.AuditRecord, titles map[logs.ID]string, account string) string {
	who := account
	if r.Machine != (logs.ID{}) {
		who = "machine " + shortID(r.Machine)
	}
	device := "-"
	if r.Authority != (logs.ID{}) {
		device = shortID(r.Authority)
	}
	what := r.Kind + " " + shortID(r.Object)
	if t := titles[r.Object]; t != "" {
		what += " " + t
	}
	if r.Number != nil {
		what += fmt.Sprintf(" #%d", *r.Number)
	}
	return strings.Join([]string{"  " + r.At.UTC().Format(time.RFC3339), who, device, what}, "  ")
}
