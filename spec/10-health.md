# 10 Password health (phase 2, AP 2.8)

Draft 1. The password health check ("Gesundheit", konzept 1.1 and 11) tells the user which of their passwords are
weak, reused, exposed in known breaches or old, and which sites offer TOTP or passkeys that an item does not use yet.
Rules carry the prefix `HE-`. Implemented in `core/health` (strict package), the CLI `symbolon health`
(`cmd/symbolon`) and the security report of the desktop contract (`ui/src/backend/types.ts`).

## 1. Principles

- HE-1 (client only): every analysis runs on the client over plaintexts it has already decrypted and verified
  (04 IT-1…IT-6, HD-7). The check sends **nothing** to the Symbolon server beyond the ordinary sync the client does
  anyway; there is no health RPC, no health state on the server and no flag in any server-visible object. The server
  learns nothing new (G10); a malicious server cannot influence the result except by what it can already do to the
  item set (withhold, roll back: detected by HD-2, HD-7).
- HE-2 (one network contact): the only network request of the health check is the k-anonymous range query of §5
  to exactly one host, `api.pwnedpasswords.com`. It is on by default (konzept 1.1 table: "Leak-Prüfung (HIBP) |
  Netzwerk | k-Anonymität, aus dem Client | an") and can be switched off per run and permanently (HE-25). The site
  list of §7 and the strength estimator of §3 are local; nothing else is fetched (no icons: phase 3, AP 3.11).
- HE-3 (no secrets in output or logs): reports name items (vault, id, title) and categories with numbers (estimated
  bits, number of items sharing a password, breach count, age in days); they never contain a password, a hash or a
  hash prefix of one. The CLI never logs; errors carry no secret material (engineering "Secrets").

## 2. What is analysed

- HE-4 (items): every live item of every vault the device reads: the personal vault, the account's secrets vaults
  and the shared vaults granted to the account (05 §8). Excluded: items in the trash (04 TR-1, TR-8), tombstones
  (IT-7), unsupported items (IT-9, IT-13) and the CLI's own directory records (tags `symbolon:`…).
- HE-5 (passwords): the values of the fields of kind `password` (04 §1.1; only `login` items carry them). Other
  secret kinds (`pin`, `hidden`, `card-*`, `api-*`, `ssh-private-key`, `passphrase`) are not analysed: a PIN is weak
  by construction, API tokens and key passphrases are not typed into web sites and never appear in breach corpora
  as passwords. An empty value is not analysed.
- HE-6 (shared vaults): an item of a shared vault counts like an own item for every category. Reuse (§4) is
  computed over **all** vaults the account reads: the same password in the personal vault and a family vault is
  reused, whoever wrote either item. A member only ever sees findings about items it can read anyway; the report
  is computed per device and never shared.

## 3. Weak passwords (strength estimate)

The estimator is small and auditable on purpose (about 250 lines, no dependency). It is a simplified version of the
"minimum guesses over a match sequence" idea of zxcvbn (Wheeler, USENIX Security 2016) without its large
dictionaries. It returns an estimate in bits (log2 of the guesses an attacker who knows the patterns below needs).

- HE-7 (input): the password as Unicode code points. Only the first 64 code points are estimated (`MaxEstimate`);
  longer passwords are estimated by their prefix, which can only lower the estimate.
- HE-8 (classes): lower `a-z` (26), upper `A-Z` (26), digit `0-9` (10), ASCII symbol (the other 33 printable ASCII
  characters, space included), other (every other code point, counted as 100).
- HE-9 (segments): the password is split into segments; for a segment `s` of `n` code points the cheapest of these
  costs applies (log2, bits):

  | Pattern | Condition | Bits |
  |---|---|---|
  | brute force | always | `n · log2(P)`, `P` = sum of the cardinalities of the classes occurring in `s` |
  | repeat | `n ≥ 3`, all code points equal | `log2(card(class)) + log2(n)` |
  | sequence | `n ≥ 3`, every step is +1 or every step is −1, all in one class of lower, upper, digit | `log2(card(class)) + 1 + log2(n)` |
  | keyboard | `n ≥ 4`, the lowercased segment is a substring of a keyboard row or of its reverse | `log2(2 · L) + log2(n) + caps(s)` |
  | year | `n = 4`, all digits, value 1900…2099 | `log2(200)` |
  | word | `3 ≤ n ≤ 16`, the lowercased segment (or its l33t folding) is word number `k` (1-based) of the built-in list | `log2(k) + caps(s) + leet` |

  Keyboard rows are `qwertyuiop`, `asdfghjkl`, `zxcvbnm` (US) and `qwertzuiop`, `yxcvbnm` (German); `L` is the sum
  of their lengths (43). `caps(s)` is 0 without upper-case letters, 1 if only the first letter or all letters are
  upper case, otherwise the number of letters. The l33t folding maps `@`, `4` → `a`; `3` → `e`; `1`, `!` → `i`;
  `0` → `o`; `5`, `$` → `s`; `7`, `+` → `t`; `leet` is 0 if the lowercased segment itself is a word and 1 if only its
  folding is. The word list (`core/health/words.go`) holds about 120 of the most notorious passwords and password
  words in English and German, written for this project (no third-party list, §7.3).
- HE-10 (total): `bits = min over all splits of Σ cost(segment) + 2 · (segments − 1)` (dynamic programming over the
  positions; the 2 bits per additional segment approximate the attacker's choice of the next pattern or class). The
  empty password has 0 bits.
- HE-11 (verdict): a password is **weak** if its estimate is below 50 bits (`WeakBits`). 50 bits are about 10^15
  guesses: a day for one GPU against a fast unsalted hash, far beyond any online attack. The estimate is reported
  rounded down to whole bits.
- HE-12 (limits, stated): the estimate is an approximation for ranking, not a guarantee. Without a large dictionary,
  passphrases of common words and passwords built from words outside the list are **overestimated** (a four-word
  passphrase of common words counts as brute-force letters); the breach check (§5) catches dictionary passwords
  that are in breach corpora. Mixed-class random passwords are estimated as mask attacks (per-class runs), so an
  8-character random password counts as weak.

## 4. Reused passwords

- HE-13 (keyed hashes): the analysis does not keep a map of plaintext passwords. For each run it draws a fresh random
  32-byte key `K_r` and computes `t = MAC(K_r, "health-reuse", password)` (01 §2) per password; items are grouped by
  `t`. `K_r` and the tags live in memory for the run only and are never persisted or printed.
- HE-14 (definition): a password is **reused** if its tag occurs in two or more distinct items (HE-4, HE-6). Two
  password fields of one item with the same value are not reuse. The finding names every item of the group and the
  group size.

## 5. Exposed passwords (Have I Been Pwned, k-anonymity)

### 5.1 Request

- HE-15 (digest): `D = SHA-1(UTF-8(password))` as 40 upper-case hex digits (`crypto.PwnedDigest`; SHA-1 is required
  by the service and used for nothing else). Prefix `p = D[0:5]`, suffix `x = D[5:40]`.
- HE-16 (query): `GET https://api.pwnedpasswords.com/range/<p>` with exactly the headers `User-Agent: symbolon` and
  `Add-Padding: true` (plus what the HTTP stack adds: `Host`, `Accept-Encoding`). No authentication, no cookies (no
  cookie jar), no query string, no body, no other header, no redirect is followed. Each distinct prefix is queried at
  most once per run, sequentially, in ascending order.
- HE-17 (client): the HTTP client accepts exactly the host `api.pwnedpasswords.com`, scheme `https`, port 443: the
  dialer refuses any other address, redirects are refused, no proxy is used. TLS 1.2 or newer with the system roots
  and normal certificate verification. A request has a timeout of 10 seconds (connect, TLS, headers and body).
- HE-18 (response limits): only status 200 is accepted; the body is read up to `MaxRangeBytes` = 1 MiB (after
  transport decompression), a longer body is an error.

### 5.2 Response parser (`health.ParseRange`)

- HE-19 (format): the body is a sequence of lines separated by CRLF (or LF), the last line optionally terminated.
  Every line is `S:C` where `S` is exactly 35 upper-case hex digits and `C` is 1…10 decimal digits without a sign
  (leading zeros allowed, as padding lines are `…:0`). Anything else — an empty line, lower-case hex, spaces, a
  second colon, a longer count, a byte outside ASCII — makes the whole response invalid (`health.ErrRange`).
- HE-20 (consistency): at most `MaxRangeEntries` = 16 384 lines; no suffix twice; at least one line (the service
  always returns hundreds of entries per prefix, with padding more). An empty or invalid response is an error,
  never "not exposed".
- HE-21 (meaning): the count of `x` is `C` of its line, or 0 if no line has it. A count of 0 (a padding line) means
  not exposed. The count is only ever shown as a number; nothing else of the response is used or shown.

### 5.3 Cache and opt-out

- HE-22 (cache): results are cached per device in the file `health` beside the client state, encrypted like every
  local cache file (07 CS-2): `CAEAD(K_state, "client-state", {holder, file: "health", counter: 0}, CBOR(Health))`,
  stored as `{v: 1, sealed}`. The cache key of a password is `MAC(K_state, "health-pwned", D)`; neither the
  password, `D`, nor the prefix is stored.

  ```
  Health = { v: 1, pwned_off: bool, pwned: [ { tag: bytes(32), count: uint, at: uint } ] }   # sorted by tag, unique
  ```

  At most 65 536 entries and 4 MiB; a file that does not decode, open or validate is discarded (treated as empty),
  because it holds nothing that cannot be fetched again. A cached result is used while `now < at + 7 days`
  (`PwnedTTL`); entries older than that are dropped when the file is written.
- HE-23 (failures): if a query fails (network, TLS, timeout, status, size, HE-19/HE-20), the leak check stops at
  that prefix and the report states "leak check incomplete" with the number of passwords checked. Passwords not
  checked are never reported as safe. Results obtained before the failure are kept and cached.
- HE-24 (no network): `--no-network` (CLI) skips the query for this run; cached results are not used either, so the
  report states "leak check skipped". Nothing is sent.
- HE-25 (opt-out): `pwned_off` in the health file switches the query off permanently on this device
  (`symbolon health hibp off`, `… on`); the report states "leak check off". The desktop app has the same switch.

## 6. Old passwords

- HE-26 (change time): login items carry `pw_changed` (04 IT-14): the writer's clock in Unix seconds when a password
  field value of the item last changed. It is inside the item ciphertext (the server learns nothing) and
  informational like `trashed` (EN-5: never used for validation).
- HE-27 (verdict): a password is **old** if `now − pw_changed ≥ 365 days` (`OldAfter`). A `pw_changed` in the future
  counts as age 0. Items without `pw_changed` (imported ones) have an unknown age and are not
  reported. "Old" is a hint, not a problem (NIST SP 800-63B advises against forced periodic changes): it does not
  change the exit code (§8).

## 7. TOTP and passkey hints

- HE-28 (hint): for a login item whose `urls` (and only those, IT-8) name a site in the site list, the report hints
  "site offers TOTP" if the list says `totp` and the item has no `totp`, and "site offers passkeys" if the list says
  `passkey` and the item has no `passkey`. A documented way (04 IT-16) counts as well: `security-key`, `passkey`, `totp` or
  `push` silences the first hint, `passkey` the second. Hints are local; no URL is fetched or sent.
- HE-28a (documented ways, 04 IT-16): the report hints "only one place" if every documented way of a login item is in the same
  place (`where`, or the kind if that is absent) and the item holds neither `totp` nor `passkey`: who loses that place is
  locked out. It hints "weak way" if a way is `phone` or `email`: others can intercept those codes or have them sent to
  themselves, whatever else protects the account. Items without documented ways get neither: nothing is known about them.
- HE-29 (matching): the host of a URL is the part after `scheme://` (if any) up to the first `/`, `?` or `#`,
  without user info (up to the last `@`) and port, lower-cased, without a trailing dot. The host and each parent
  domain with at least two labels are looked up, longest first; the first entry found applies. IP literals and
  non-ASCII hosts (not punycode) never match.

### 7.1 Site list format (`health.ParseSites`)

- HE-30: the list is ASCII text, at most 4 MiB and 200 000 entries. Lines are separated by LF (no CR). A line that is
  empty or starts with `#` is a comment. A data line is `<domain> <flags>`: `domain` has 2 to 127 labels of 1…63
  characters `a-z0-9-` (no leading or trailing hyphen), at most 253 bytes in total; `flags` is `passkey`, `totp` or
  `passkey,totp`. Domains are strictly ascending in byte order (no duplicates). Anything else rejects the whole
  list (`health.ErrSites`).

### 7.2 The shipped list

- HE-31 (pinned snapshot): the list is compiled into the binary (`core/health/sites.txt`, `go:embed`) and its
  SHA-256 is pinned in `core/health/sites.go`; the client checks the hash before it parses the list and fails
  closed (no hints) on a mismatch. Updating the list is a reviewed commit that changes the file and the pin
  together; clients never download a list.
- HE-32 (current content, OI-63): version 1 ships a **small hand-written sample** of well-known sites (fact
  entries, no third-party data). The generator for the full list from the public directories (2fa.directory,
  `2factorauth/twofactorauth`; passkeys.directory) is open: their data licences, the size after conversion and a
  reproducible conversion at a pinned upstream commit must be checked first (OI-63).

### 7.3 Update process (for OI-63)

1. Pick an upstream commit; record its URL and hash in the header comment of `sites.txt`.
2. Check the licence of the data at that commit; record it in the header and in `docs/umsetzungsplan.md`.
3. Convert with the generator (to be written: own module under `tools/`, no network at build time), sort, verify
   with `health.ParseSites`, update the SHA-256 pin, commit both files.

## 8. Report and front ends

- HE-33 (report): per item the categories `exposed` (count), `reused` (group size), `weak` (bits), `old` (days),
  `totp` and `passkey` hints, `one-way` and `weak-way` (HE-28a); totals per category; the leak-check status `checked`, `incomplete`, `skipped` (no
  network) or `off`, and the number of passwords analysed.
- HE-34 (CLI exit codes): 0 no problem; 3 at least one item is exposed, reused or weak; 4 no problem found but the
  leak check is incomplete or a vault that the device cannot use now is left out (05 EX-2); 1 error (nothing reported); 2 usage. Old passwords and hints never change the exit code.
- HE-35 (desktop): `getSecurityReport` returns the same categories with item ids for links to the items
  (`ui/src/backend/types.ts`); the UI never computes health itself and never talks to the network (ui/README.md).

## 9. Threats

| # | Adversary | Can | Cannot / mitigation |
|---|---|---|---|
| H1 | Symbolon server (malicious) | Withhold or roll back items (detected by HD-2, HD-7) | Learn that a check ran or any result (HE-1); influence the verdicts of items it serves (they are signed) |
| H2 | Network observer | See TLS connections to `api.pwnedpasswords.com`, their number, timing and padded sizes | See prefixes or counts (TLS); responses are padded (`Add-Padding`), so the response size does not reveal whether a suffix is present |
| H3 | HIBP operator (or a CDN in front of it) | Learn the 5-hex-digit prefixes (20 bits of each SHA-1), the number of distinct prefixes and the client IP address | Learn a password: each prefix matches ~ 10^6 known hashes and unknowable many others; nothing else is sent (HE-16). Correlation of the prefixes of one user over runs is limited by the cache (HE-22) |
| H4 | HIBP operator (malicious response) | Claim any count for any suffix, return garbage, huge, empty or slow responses | Crash or exhaust the client (size and line limits before allocation, HE-18–HE-20, timeout HE-17, fuzzed parser); make a password look safe beyond the count it returns (an invalid or empty response is an error, never "not exposed", HE-23); inject content (only a number is shown) |
| H5 | DNS or routing attacker | Redirect the connection | Impersonate the host without a certificate for it (TLS with system roots); make the client talk to another host (allow-list in the dialer, no redirects, HE-17) |
| H6 | Local attacker with the user's files | Read the health cache | Read it without `K_state` (CS-2); with `K_state` it learns only MAC tags, counts and times (HE-22) |
| H7 | Malicious vault member | Write items with misleading `pw_changed` or `signin` | More than a wrong hint on items it can write anyway |

## 10. Open points

- OI-63: generator and licence check for the full TOTP and passkey site lists (§7.2).
- OI-64: queries go through no proxy (HE-17); environments that need an HTTP proxy cannot use the leak check yet.
- Icons stay in phase 3 (AP 3.11).
