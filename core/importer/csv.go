package importer

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
)

// CSV (IE-12): a header row, columns mapped by name or by Options.Map, one login (or note) per row.

// MaxColumns bounds the columns of a CSV file.
const MaxColumns = 64

// CSV properties, in the order they claim columns.
const (
	csvTitle    = "title"
	csvUsername = "username"
	csvPassword = "password"
	csvURL      = "url"
	csvNotes    = "notes"
	csvTOTP     = "totp"
	csvTags     = "tags"
	csvFolder   = "folder"
	csvType     = "type"
)

var csvProps = []string{csvTitle, csvURL, csvPassword, csvNotes, csvTOTP, csvTags, csvFolder, csvType, csvUsername}

var csvSynonyms = map[string][]string{
	csvTitle:    {"title", "name"},
	csvUsername: {"username", "user name", "login_username", "login", "user", "email", "e-mail"},
	csvPassword: {"password", "login_password"},
	csvURL:      {"url", "uri", "website", "web site", "login_uri"},
	csvNotes:    {"notes", "note", "extra", "comments"},
	csvTOTP:     {"totp", "otp", "otpauth", "login_totp", "one-time password"},
	csvTags:     {"tags"},
	csvFolder:   {"folder", "group", "grouping", "vault"},
	csvType:     {"type"},
}

// csvIgnored are bookkeeping columns of known exporters that are not imported as fields.
var csvIgnored = []string{"guid", "id", "httprealm", "formactionorigin", "timecreated", "timelastused",
	"timepasswordchanged", "favorite", "reprompt", "icon", "last modified", "created", "archived", "fields"}

// MapKeys are the properties Options.Map may name.
var MapKeys = []string{csvTitle, csvUsername, csvPassword, csvURL, csvNotes, csvTOTP, csvTags, csvFolder, csvType}

func parseCSV(data []byte, o *Options, r *Result) error {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	if !validUTF8(data) {
		return ErrFormat
	}
	rd := csv.NewReader(bytes.NewReader(data))
	header, err := rd.Read()
	if err != nil {
		return ErrFormat
	}
	if len(header) > MaxColumns {
		return ErrTooLarge
	}
	cols, err := csvColumns(header, o.Map)
	if err != nil {
		return err
	}
	for {
		row, err := rd.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return ErrFormat
		}
		csvRow(r, header, cols, row)
	}
}

// csvColumns assigns columns to properties: Options.Map first, then the synonyms (case-insensitive, first match).
func csvColumns(header []string, m map[string]string) (map[string]int, error) {
	cols := map[string]int{}
	used := map[int]bool{}
	for prop, name := range m {
		if !slices.Contains(MapKeys, prop) {
			return nil, ErrFormat
		}
		i := slices.IndexFunc(header, func(h string) bool { return strings.EqualFold(strings.TrimSpace(h), name) })
		if i < 0 {
			return nil, ErrFormat
		}
		cols[prop], used[i] = i, true
	}
	for _, prop := range csvProps {
		if _, ok := cols[prop]; ok {
			continue
		}
		for i, h := range header {
			if used[i] {
				continue
			}
			if slices.Contains(csvSynonyms[prop], strings.ToLower(strings.TrimSpace(h))) {
				cols[prop], used[i] = i, true
				break
			}
		}
	}
	return cols, nil
}

// csvRow turns one row into an item.
func csvRow(r *Result, header []string, cols map[string]int, row []string) {
	get := func(prop string) string {
		i, ok := cols[prop]
		if !ok {
			return ""
		}
		return row[i]
	}
	typ := items.TypeLogin
	if csvNoteType(get(csvType)) {
		typ = items.TypeNote
	}
	b := newBuilder(typ)
	b.title(get(csvTitle))
	b.field(items.KindUsername, "", get(csvUsername))
	b.field(items.KindPassword, "", get(csvPassword))
	for _, u := range strings.Split(get(csvURL), "\n") {
		b.url(u)
	}
	b.note(get(csvNotes))
	for _, t := range strings.FieldsFunc(get(csvTags), tagSeparator) {
		b.tag(t)
	}
	b.tag(get(csvFolder))
	b.otp(r, "", get(csvTOTP))
	assigned := map[int]bool{}
	for _, i := range cols {
		assigned[i] = true
	}
	for i, h := range header {
		if assigned[i] {
			continue
		}
		if slices.Contains(csvIgnored, strings.ToLower(strings.TrimSpace(h))) {
			continue
		}
		b.field(items.KindText, h, row[i])
	}
	b.finish(r)
}

// csvNoteType reports whether a type column names a note.
func csvNoteType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "note", "securenote", "secure note":
		return true
	}
	return false
}
