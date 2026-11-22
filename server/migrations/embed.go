// Package migrations embeds the goose migrations of the Symbolon server schema. Applied migrations never change;
// a fix is a new numbered file.
package migrations

import "embed"

// FS holds every migration file (*.sql).
//
//go:embed *.sql
var FS embed.FS
