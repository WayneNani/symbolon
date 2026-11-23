// Package health is the password health check of spec/10 (AP 2.8): weak passwords (a small pattern-based strength
// estimate, §3), reused passwords (keyed hashes in memory, §4), exposed passwords (the k-anonymous Pwned Passwords
// range query, §5: the response parser and the cache; the network request itself is an injected Fetcher), old
// passwords (§6) and TOTP and passkey hints from an embedded, hash-pinned site list (§7).
//
// The package does no I/O of its own: it never opens a connection, reads a file or talks to the Symbolon server
// (HE-1). Everything it reports names items and numbers, never a password, a digest or a prefix (HE-3).
//
// Parsers of untrusted bytes (ParseRange for the range service, ParseSites for the list, OpenCache for the local
// file) check sizes before they allocate, never panic and have fuzz targets. Decisions consist of single
// conditions (strict package, docs/engineering.md).
package health
