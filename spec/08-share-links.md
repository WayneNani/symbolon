# 08 Share links (phase 2, AP 2.7)

Draft 1. Share links ("Freigabe-Links", konzept 7.8) give one copy of one item, selected fields or a free text to a
person **outside the instance**: no account, no app, only a browser. Options: expiry date, maximum number of views,
optional password, optional email confirmation of the recipient, revocation by the owner. Email confirmation
(modes 0x03 and 0x04, the separate optional `symbolon-mailer`, phase 3, OI-17) is specified for share and request
links together in 18 §10 (rules `MC-`, model M12); this file states where it changes the share-link flow. Request
links are 18. Rules carry the prefix `SL-`; SL-1…SL-4 keep the meaning they had in 05 §12 of draft 1. Formal model: M6
(`formal/m6-share-link.pv`, §10).

## 1. Parties and threat model

- **Sender**: a confirmed device of a Symbolon account (native client: CLI, later desktop and mobile). It holds the
  plaintext and creates the link. Unconfirmed devices may not create links (07 §4, AL-12).
- **Recipient**: a person with a browser and the link, optionally a password received over a second channel.
- **Server**: stores the encrypted copy, enforces expiry, view count and revocation, and serves the static recipient
  page `symbolon-share` under the fixed path `/share/` (§7). It is the adversary of 00: it may read and change
  everything it stores, withhold, replay or swap ciphertexts and metadata, ignore expiry, view limits and
  revocation, log every request, and serve a modified recipient page.
- **Network attacker**: sees TLS-protected traffic only; can replay requests within TLS limits it cannot break.
- **Link observers**: anyone who sees the link later (chat history, mail archive, a screenshot, browser history
  sync, a link-preview bot) but not the password.

What the design guarantees and what it does not (SL-3):

| Property | Against | Holds because |
|---|---|---|
| Confidentiality of the content | server, network, DB backups | the server never sees `K_link` (URL fragment, §2) |
| With a password: the link alone is not enough | link observers | the content key needs `K_link` **and** the password (§3); an honest server releases the ciphertext only against a value derived from both (§5) and deletes the share after 10 failed attempts |
| Integrity and authenticity of the content and its metadata for the recipient | server, network | CAEAD-GCM with a key only the sender (and link holders) can derive; meta is the AD; the id is in the AD and in the key schedule, so content of another link, a changed expiry or a changed view limit is rejected (SL-8) |
| Expiry, view limit, revocation | link observers, honest server | **server-enforced only**. A malicious server can ignore them; it still cannot read the content. Out of scope for the harness beyond documenting this limit |
| Availability | – | none: the server can withhold or delete the share at any time |
| With email confirmation: the link (and the password) alone are not enough | link observers facing an honest server | the honest server releases the ciphertext only against a one-time code mailed to the address the sender sealed (18 §10, MC-6); **server-enforced only**, it adds no key material (M12) |
| The page the recipient runs | a malicious server | **not guaranteed**: the server serves the page and could serve JavaScript that exfiltrates `K_link` and the password of this one share (R10, accepted risk limited to the share). Mitigations in §7 |

Not detected: a malicious server that serves the genuine ciphertext more often than allowed, or after expiry or
revocation (only the sender's list of views would be wrong). A server that serves an **older** ciphertext of the
**same** link cannot exist: a link's content is immutable, there is no update.

## 2. Link format (SL-5)

```
id      = random(16)                       # share id, unguessable (128 bits)
K_link  = random(32)                       # link key
mode    = 0x01 (no password) | 0x02 (password) | 0x03 (email, 18 §10) | 0x04 (email and password)
L       = mode ‖ id ‖ K_link               # 49 bytes
URL     = <origin> "/share/#" base64url(L) # RFC 4648 §5 without padding: 66 characters
```

- SL-5: the whole link secret, **including the id**, is in the URL fragment. Browsers never send the fragment to
  the server, not in the request line, not in `Referer`; the request for the page is the same for every link, so
  access logs of the server and of reverse proxies contain neither the id nor the key. The page sends the id only in
  the body of the fetch request (§6). The fragment parser accepts exactly 66 base64url characters (no padding, no
  other characters, no trailing bits set: the decoded value must re-encode to the same text), a known `mode` and
  nothing else; otherwise the link is rejected (`sharelink.ErrLink`).
- Draft-1 konzept form `/s/<id>#<K_link>` is replaced: an id in the path appears in every access log and would let
  anyone who reads the logs spend the failed-attempt budget of a link (§5).
- `<origin>` is the server's public origin (`SYMBOLON_ORIGIN`, 05 §17). The fragment does not name the origin.

## 3. Key schedule (SL-6, SL-7)

```
if mode ∈ {0x02, 0x04}:
    pw   = UTF-8(NFC(password))                         # 1 ≤ |pw| ≤ 1024 bytes after normalisation (SL-6)
    P    = PBKDF2-HMAC-SHA-256(pw, salt = LABEL("share-password") ‖ id, c = 600 000, dkLen = 32)
    ikm  = K_link ‖ P
else:
    ikm  = K_link
okm      = HKDF(ikm, salt = id, info = LABEL("share-key") ‖ mode, L = 96)
K        = okm[0:32]                                    # content key (CAEAD-GCM, 01 §4)
A        = okm[32:64]                                   # access secret, sent to the server when opening
K_mail   = okm[64:96]                                   # address key, modes 0x03 and 0x04 only (18 §10, MC-2)
V        = H(LABEL("share-access") ‖ A)                 # verifier, stored by the server
```

- SL-6: the password is normalised to NFC before encoding (EN-4 applies to what the user types); the empty
  password is not a password (mode 0x01, or 0x03 with email, instead). Leading and trailing white space is kept (it may be part of the
  password); the page and the native clients never trim.
- SL-7: `K` and `A` are independent outputs of one HKDF call; `V` is a hash of `A`. Knowing `A` or `V` gives
  nothing about `K`. `mode` and `id` are bound into the key, so the same `K_link` under another id or mode yields
  unrelated keys.
- **Why both secrets go into one HKDF (binding):** the server holds neither `K_link` nor the password. A password
  hash alone (for example `V = H(P)`) would let the server and everyone with a database backup guess the password
  offline at the cost of PBKDF2 per guess and then need only the link; here every offline test of a password guess
  needs `K_link` as well (formal model M6, query W1). Conversely, whoever has only the link must ask the server for
  the ciphertext with `A`, which needs the password: guessing is online, rate-limited and ends after 10 failures
  (SL-12, M6 query W2). Only someone with the link **and** the ciphertext or `V` (a malicious server holding the
  link, a recipient of a leaked database together with the link) can guess offline, at 600 000 PBKDF2 iterations
  per guess (M6 query W3 documents this as the expected limit).
- **Parameters (SL-2):** PBKDF2-HMAC-SHA-256 with 600 000 iterations is the OWASP 2023 recommendation for
  PBKDF2-SHA-256 and the strongest password KDF WebCrypto offers (Argon2id and scrypt are not in WebCrypto; review
  A13 rules out third-party code on the page). On current hardware it costs about 0.2–1 s in a browser, once per
  open. `dkLen = 32` is one SHA-256 block: longer output would multiply the defender's cost without making the
  attacker's per-guess test more expensive. The salt `LABEL("share-password") ‖ id` is unique per link (the id is
  random), so no precomputation spans links, and it is fixed by the format (no salt field the server could change).
  Iterations, salt construction, output length and every algorithm are constants of format v1; the page and the
  native clients never read them from the server, and the meta has no field for them (R5, BW07).
- Passwords are meant for a second channel (call, SMS). The sender's client warns about passwords shorter than 10
  characters; the format does not enforce a strength.

## 4. Meta and content (SL-8, SL-9)

```
meta    = { v: 1, id: bytes(16), password: bool, created: uint, expires: uint, max_views: uint }
content = { v: 1, title: text, fields: [ { name: text, value: text, concealed: bool } ], pad: bytes }
blob    = CAEAD-GCM.Seal(K, "share", meta, CBOR(content))           # 01 §4: g(1) ‖ n(12) ‖ C(32) ‖ ct ‖ tag(16)
```

- `meta` is deterministic CBOR (EN-1), at most 256 bytes. `created` and `expires` are Unix seconds (EN-5);
  `password` equals the password bit of the mode (0x02, 0x04); `max_views` is 1…100. `expires - created` is at most 30 days. The meta is the AD of
  the blob: the recipient hashes exactly the bytes it received and never re-encodes (01 §4).
- `content`: `title` at most 200 bytes, 1…32 fields, `name` at most 200 bytes, `value` at most 16 384 bytes, all text
  in NFC (EN-4); `concealed` says whether the page hides the value until "Show". `pad` is zero bytes chosen by the
  sender so that `|CBOR(content)|` is a multiple of 256 (length classes hide the exact length of short secrets from
  the server); recipients ignore its content but require it to be zeros. `|CBOR(content)|` is at most 65 536 bytes.
- A whole item is shared as its fields (title, user name, password, URL, notes, TOTP seed as concealed fields); the
  content is a copy, later changes of the item do not reach the link. Files are not part of v1 (label
  `share-chunk` reserved, OI-50).
- SL-8 (recipient checks, before showing anything): `meta` decodes strictly (canonical CBOR, exactly these keys,
  `v = 1`), `meta.id` equals the link's id and `meta.password` equals the password bit of the mode; then CAEAD-GCM.Open with the
  received meta bytes as AD succeeds (01 §4, CA-1…CA-5); then the content decodes strictly (SL-9). Any failure shows
  "the content was changed or the password is wrong" and nothing of the content. Expiry and view limit are shown from
  the authenticated meta ("valid until …, at most N views"), never from server responses.
- SL-9: content decoding is strict (canonical CBOR, exactly the keys above, `v = 1`, limits above, NFC, `pad` all
  zeros); unknown keys are rejected (no silent extension).

## 5. Server (SL-10 … SL-16, SL-20)

Connect service `symbolon.v1.ShareLinkService` (api/symbolon/v1/sharelink.proto), table `app.share_links` with RLS
and FORCE.

| RPC | Privilege | Effect |
|---|---|---|
| `CreateShareLink(id, meta, blob, verifier, mail)` | `account.write` | stores a share of the caller's account; `mail` is the sealed address `E` of a share with email (18 §10, MC-4), empty otherwise |
| `ListShareLinks(after, page_size)` | `account.read` | the caller's shares with state, views (times), failed attempts, email, codes sent and wrong codes; never meta, blob, verifier or `E` |
| `RevokeShareLink(id)` | `account.write` | the owner ends a share now: ciphertext, verifier and `E` are deleted |
| `SendShareLinkCode(id, access, mail_key)` | public | queues a code for the sealed address of a share with email (MC-5) |
| `OpenShareLink(id, access, code)` | public | the recipient's fetch: checks, counts and returns `meta` and `blob`; `code` only for a share with email (MC-6) |

- SL-10 (create): the server parses `meta` with the same strict decoder as clients (`core/sharelink.ParseMeta`) and
  takes `expires` and `max_views` from it, so the enforced values are the ones the recipient sees. It requires
  `meta.id` = the request id, `expires` in the future and at most 30 days (plus one hour for clock skew) after the server's current time,
  `max_views` 1…100, `|blob|` between 61 and 65 536 + 61 bytes, `|verifier|` = 32 and `|mail|` 0 or 317 (`mail`
  only with `SYMBOLON_MAIL_CONFIRM=on`, MC-16). An id that exists is a conflict.
  At most 256 active shares per account. The server stores id, owner, meta, blob, verifier, `expires`, `max_views`;
  it never receives `K_link`, `K`, `A` or the password.
- SL-11 (open, atomic view counting): in one transaction the row is locked (`select … for update`); a share that does
  not exist, is revoked, used up, locked or expired, or whose owner is disabled (SL-20), is "not found" (one error for
  all, the page says "expired, used up or revoked"); otherwise `H(LABEL("share-access") ‖ access)` is compared with
  the stored verifier; the database compares SHA-256 of both values, so the timing of the comparison reveals nothing
  usable about the verifier (a prefix match of the outer hashes says nothing about `V`). For a share with email the
  code is checked next (18 MC-6: no current code or a wrong one is "unauthenticated", a wrong one counts towards the
  lock after 5 wrong codes, MC-8; the right one is used, MC-7). On success the view is counted (time appended, no IP
  address) and, **in the same transaction**, if it was the last view, blob, verifier and `E` are deleted (set to null)
  before the response leaves the database. Two concurrent opens of a one-view link therefore return the ciphertext
  once.
- SL-12 (failed attempts): a wrong `access` increments the share's failed-attempt counter and returns "permission
  denied" ("wrong password"). At 10 failures the share is **locked**: blob and verifier are deleted. With a password,
  someone holding only the link therefore gets at most 10 online guesses; without a password a wrong `access` means a
  broken link or an attack.
- SL-13 (expiry): a share is never served at or after `expires`. Expired shares lose blob and verifier at the next
  purge: every create, list and open runs a bounded purge (at most 100 rows), and the server additionally purges
  every 5 minutes. Rows whose end (expiry, last view, revocation, lock) is more than 30 days ago are deleted, so the
  owner's list shows recent history only.
- SL-14 (revocation): the owner's `RevokeShareLink` deletes blob and verifier at once and marks the share revoked.
  An honest server never serves it again; a malicious server could keep a copy (§1).
- SL-20 (disabled account): while the owner's account is disabled by the operator (05 SV-5), every public call on its
  shares (`OpenShareLink`, `SendShareLinkCode`) answers "not found", exactly as for an unknown share and before the
  access secret is compared: nothing is released, and no view, failed attempt, wrong code or code request is counted.
  Code mails that already wait are not handed to the mailer (18 MC-10). Nothing is deleted: when the account is
  enabled, its shares work again with their counters unchanged, until their original `expires`, which keeps running.
  Once the disable has returned, no open that began before it is still in progress (the disable waits for the locked
  rows). Residual: whoever opened the share before keeps the content, and a code mail the mailer had already claimed
  is still sent (its code opens nothing while the account is disabled). Server-enforced only, as SL-3.
- SL-15 (rate limits): `OpenShareLink` (and `SendShareLinkCode`) is limited per client address (an IPv6 address counts with its /64; 10 at once, then one per 6 s) in addition to
  the general public limit; the per-share counter of SL-12 is the bound that matters for password guessing.
- SL-16 (logging and audit): the server never logs share ids, access values, verifiers, meta or blobs; application
  logs carry only the RPC name and the result code. Connect requests carry the id in the body, not in the path.
  The audit trail (`app.audit_log`) records create, revoke, open and lock with the owner and a 32-bit prefix of the
  id (`log_ref`, enough to correlate with the owner's list, too short to address a share) and never anything secret;
  IP addresses are not stored (konzept 7.8).

## 6. Recipient page flow (SL-17 … SL-19)

1. Load `/share/` (static: `index.html`, `share.js`, `share.css`). Parse `location.hash` (SL-5); then remove the
   fragment from the address bar and the current history entry (`history.replaceState`), so that a screenshot or a
   synchronised history no longer carries it.
2. SL-17: nothing is fetched and no view is spent before the user clicks "Show" (with a password: submits the
   password form). Link-preview bots that execute JavaScript therefore do not consume a one-view link.
3. Derive `K` and `A` with WebCrypto (`PBKDF2`, `HKDF`, §3). `POST <origin>/symbolon.v1.ShareLinkService/OpenShareLink`
   with the Connect JSON protocol: `{"id": base64(id), "access": base64(A)}`, no credentials, no cookies. With
   email (mode 0x03, 0x04) the code step of 18 §10.6 comes first: `SendShareLinkCode` with `K_mail`, the recipient
   types the mailed code, and the open carries it (`"code": "123456"`); every view needs a new code (MC-7).
4. Check and open as SL-8; render the content.
5. Errors: "not found" → expired, used up or revoked; "permission denied" → wrong password (or a damaged link);
   "resource exhausted" → too many attempts, wait; "unauthenticated" → wrong or expired code; anything that fails
   SL-8/SL-9 → "changed or wrong password".

- SL-18 (headers of the page, set by the server for `/share/` and its two assets):
  `Content-Security-Policy: default-src 'none'; script-src <origin>/share/share.js; style-src <origin>/share/share.css;
  connect-src <origin>/symbolon.v1.ShareLinkService/OpenShareLink; img-src 'none'; font-src 'none'; object-src 'none';
  base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'`,
  `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store`, `Permissions-Policy` denying camera,
  microphone, geolocation, payment, USB and clipboard reading and allowing `clipboard-write=(self)`. `index.html` repeats the policy as `<meta>` with `'self'` sources and
  `<meta name="referrer" content="no-referrer">` (defence in depth if a proxy drops headers) and loads
  `share.js` and `share.css` with Subresource Integrity (`sha384`).
  With email confirmation on (MC-16), `connect-src` also lists `<origin>/symbolon.v1.ShareLinkService/SendShareLinkCode`.
- SL-19 (rendering, XSS): the page builds its DOM only with `createElement` and `textContent`; there is no HTML
  sink (Trusted Types without a policy make every sink throw). Concealed values are hidden until "Show" and copied
  with `navigator.clipboard.writeText` on request. The page has no third-party code at runtime (SL-1), no storage
  (no cookies, `localStorage`, IndexedDB), no external requests except the one fetch (and the code requests of a
  share with email), and no `eval`.

## 7. The page artefact (SL-1)

- Source: `share/` (TypeScript, own npm package with development dependencies only; no runtime dependency). Build:
  `make share-page` runs `npm ci --ignore-scripts` and `share/build.sh`, which bundles to `share.js` and `share.css`
  with fixed names, writes `index.html` with SRI hashes and prints the SHA-256 of the three files. The build is
  reproducible (fixed tool versions from the lockfile, no timestamps, no absolute paths); `make share-verify` builds in
  a clean copy and compares with the published hashes in `share/SHA256SUMS`, which are part of each release's notes.
  The release workflow builds the page twice, on the runner and inside the server image build, and fails unless both
  give these hashes; the server image carries the files in `/usr/share/symbolon/share` (OI-52).
- Dependencies: **none at runtime** (the bundle contains only the page's own code; WebCrypto, DOM and `fetch` come
  from the browser). Development dependencies, exact versions at least two weeks old, lockfile with integrity hashes,
  `npm ci --ignore-scripts`, the same versions as `ui/` (no new packages for the repository):

  | Package | Why |
  |---|---|
  | `typescript` | strict typechecking of the page |
  | `vite` | bundles the modules into one `share.js` (library mode: no hashes, no chunks, no polyfills) |
  | `vitest`, `@vitest/coverage-v8` | tests and the coverage gate (100 % statements, lines, functions; ≥ 95 % branches) |
  | `jsdom` | DOM for the tests |
  | `axe-core` | accessibility checks of every state of the page |
  | `eslint`, `@eslint/js`, `typescript-eslint` | lint with the attack-surface rules (no HTML sinks, no storage, network and clipboard only in the entry point) |

- The server serves the page only when `SYMBOLON_SHARE_DIR` names a directory with exactly these three files; it
  reads them once at start, logs their SHA-256 and serves them from memory. Without the setting the server serves no
  HTML (konzept 9.2) and `ShareLinkService` is not mounted (share links off, the default; konzept 1.1).
  Clients say that the server does not offer them, not that something failed; the same holds for 18 §7.
- A suspicious recipient compares the served files with `share/SHA256SUMS` of the release (for example
  `curl -s <origin>/share/share.js | sha256sum`). This does not protect against a server that serves a modified page
  to a chosen victim only; native clients that open links themselves (later: universal/app links) avoid the page.

## 8. Native client

- `symbolon share-link create` (05 §12, docs/cli.md) builds the content, runs §2–§4, uploads `id`, `meta`, `blob`
  and `V` and prints the URL once; `K_link` and the password are not stored. `list` shows the account's shares from
  the server (state, views with times, failed attempts) and `revoke` ends one.
- Go implementation: `core/sharelink` (format, key schedule, Create/Open), `core/crypto` (CAEAD-GCM, PBKDF2).
  Test vectors: `spec/test-vectors/caead-gcm.json`, `share-link.json`, checked by Go and by the page's tests.

## 9. Rules summary

SL-1 page without third-party code, reproducible, published hash (§7) · SL-2 parameters fixed by the format, none
from the server (§3) · SL-3 properties and limits (§1) · SL-4 email confirmation (18 §10, MC-1…MC-16) · SL-5 link format
(§2) · SL-6 password normalisation · SL-7 key schedule (§3) · SL-8 recipient checks · SL-9 strict content (§4) ·
SL-10 create · SL-11 atomic open · SL-12 failed attempts · SL-13 expiry · SL-14 revocation · SL-15 rate limits ·
SL-16 logging (§5) · SL-17 click to open · SL-18 headers · SL-19 rendering (§6) ·
SL-20 disabled account (§5).

## 10. Formal model M6

`formal/m6-share-link.pv` (ProVerif). The server is the Dolev-Yao attacker and receives `id`, `meta`, `blob` and `V`
of every share and every `A` a recipient sends; links travel to recipients over a private channel, passwords over
another. Results are recorded in `formal/README.md` (section M6):

| ID | Property | Expected |
|---|---|---|
| C1 | content secret against server and network (without password) | proved |
| C2 | content secret against server and network when the password leaked (only `K_link` protects it) | proved |
| C3 | content secret against a link observer who has the link but not the password, even with a malicious server | proved (the password is a strong name here; guessing is W1–W3) |
| A1 | recipient accepts `(id, meta, content)` only if the sender created exactly that share (integrity and authenticity, malicious server) | proved |
| A2 | replay: a recipient of link B never accepts content or meta of link A | proved (implied by A1 with the id in the event) |
| W1 | password as weak secret: the server alone (meta, blob, `V`, all `A`s) cannot test guesses offline | proved |
| W2 | password as weak secret: a link holder facing an **honest** server cannot test guesses offline | proved |
| W3 | password as weak secret: link holder **and** ciphertext (malicious server with the link) can test guesses offline | attack (documented limit: PBKDF2 cost per guess) |
| S1 | sanity: without the password in the key schedule, the link alone reveals the content | attack, as expected |
| S2 | sanity: with a verifier `V = H(P)` that does not involve `K_link`, the server can test password guesses offline | attack, as expected (this is why §3 binds the two) |
| S3 | sanity: a blob sealed without the meta as AD lets the server change expiry or view limit undetected | attack, as expected (this is why the meta is the AD) |
| R1 | reachability: the honest recipient accepts, also through the honest server of W2 | reachable |

All results as expected (ProVerif 2.05, under one second). The model found no attack on the protocol; the
password binding of §3 (rather than a password-only verifier) and the meta as AD are the two design choices the
sanity queries S2 and S3 show to be necessary.

The email factor (modes 0x03, 0x04) is modelled separately in M12 (18 §10.8): it leaves C1–C3 unchanged, makes a
leaked link alone insufficient at an honest server, and its sanity attacks show why the address is sealed by the
sender and never served to the page.

## 11. Follow-ups

Email confirmation in the desktop and mobile apps (OI-176); files in share links (OI-50); native
opening of links without the page (universal/app links, a CLI `share-link open`, OI-51); team policies for links (forbid, require a password, limits; phase 3).
