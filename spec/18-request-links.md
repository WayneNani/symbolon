# 18 Request links (phase 3, AP 3.9)

Draft 1. Request links ("Anfrage-Links", konzept 7.9) are the reverse of share links (08): a Symbolon user asks a
person **outside the instance** for a secret (a customer's server login, a service provider's API key, a router PIN).
The requester's client creates a link; the submitter opens it in a browser, fills in the requested fields and the
page encrypts them to a key only the requester holds. The server stores ciphertext only. Options: expiry, maximum
number of submissions, optional password, target vault, revocation. Rules carry the prefix `RL-`; RL-1…RL-4 keep the
meaning they had in 05 §13 of draft 1 (RL-1 and RL-3 are sharpened below). Formal model: M7
(`formal/m7-request-link.pv`, §11). Email confirmation of submitters and of share-link recipients is specified in
§10 and not implemented (OI-17).

## 1. Parties and threat model

- **Requester**: a confirmed device of a Symbolon account (native client: CLI, later desktop and mobile). It creates
  the link, holds the request's private key (wrapped under the account key AK, §5) and processes the inbox.
  Unconfirmed devices may not create links (07 §4, AL-12).
- **Submitter**: a person with a browser and the link, optionally a password received over a second channel. Not
  authenticated (RL-3).
- **Server**: stores what the requester uploads and the submissions, enforces expiry, the submission limit,
  revocation and the failed-attempt lock, and serves the static submitter page under the fixed path `/request/`
  (§8). It is the adversary of 00: it reads and changes everything it stores, withholds, replays, swaps or forges
  objects, ignores every limit, logs every request and may serve a modified page.
- **Link observers**: anyone who sees the link later (chat history, mail archive, a link-preview bot) but not the
  password.

| Property | Against | Holds because |
|---|---|---|
| Confidentiality of a submission | server, network, DB backups, link observers, other submitters of the same link | it is HPKE-encrypted (§6) to a key pair whose private key only the requester holds; the public key reaches the page inside the form, which the link pins (RL-1) |
| The server cannot substitute the requester's key, the purpose, the fields, the expiry or the limit shown to the submitter | server, also together with a link holder | the fragment carries `pin`, a hash over the exact terms and form (§3, RL-1); the form is additionally CAEAD-GCM-sealed under a key from the link (and the password) |
| The requester gets exactly what was submitted **for this link** | server, network | HPKE `info` names the request id and `aad` is the pin; the requester's state (key, target vault, pin) is wrapped under AK with the request id in the AD (§5) |
| The server alone cannot submit | server without the link | it knows neither the public key (inside the form, sealed under `K_form`) nor the pin that is the HPKE `aad` (M7 A1; sanity S2: with both public it could). Draft-1 05 §13 stored `pk` at the server in the clear |
| Who submitted | – | **not authenticated** (RL-3, explicit R11 exception): anyone with the link (and the password) can submit, including a server that also holds the link. The requester's client shows every submission as unconfirmed |
| Expiry, submission limit, revocation, lock, no replay of a stored submission | link observers, honest server | **server-enforced only** (as SL-3). A malicious server can accept more submissions, accept after expiry or replay a stored submission; it still cannot read or change one |
| Availability | – | none |
| The page the submitter runs | a malicious server | **not guaranteed**: the server serves the page and could serve JavaScript that sends the typed secret elsewhere (R10, accepted risk limited to that one submission; mitigations as 08 §7) |
| Post-quantum confidentiality | a future quantum attacker who stored submissions | **partly** (§2, RL-20): v1 uses X25519 in the browser, not X-Wing. The attacker also needs the link, because the public key travels only inside the sealed form |

## 2. Decision: X25519 in the browser, post-quantum gap documented (RL-20, OI-11)

Everything else in Symbolon uses X-Wing (ML-KEM-768 + X25519, A7). The submitter page runs in an arbitrary browser
and has no third-party code (SL-1, review A13). State of WebCrypto in November 2026:

| Engine | X25519 (`deriveBits`) | ML-KEM / hybrid KEM (`encapsulateBits`) |
|---|---|---|
| Chromium | since 133 | DevTrial behind the flag `webcrypto-pqc` (Chrome 150; ML-KEM-768/1024 and `MLKEM768-X25519`); an Edge origin trial ended 2026-10-20 |
| Firefox | since 130 | ML-KEM-512/768/1024 in Firefox 157, disabled by default (`dom.webcrypto.encapsulation.enabled`, on in Nightly only); no hybrid |
| Safari (WebKit) | since 17 | none; WebKit's standards position on the WICG proposal is neutral |

The algorithms are specified in the WICG draft "Modern Algorithms in the Web Cryptography API" (not on the W3C
standards track). Options considered:

| Option | Assessment |
|---|---|
| (a) X25519 only, documented post-quantum gap | WebCrypto in every current browser, no third-party code, one code path. Chosen |
| (b) vendored ML-KEM in TypeScript/WASM (pinned hash, test vectors) | the only page that faces a malicious server would run several thousand lines of lattice code that no external review of this project has seen, against review A13 and SL-1; a side-channel or decoding bug there leaks exactly the secrets the page exists to protect. Rejected for v1 |
| (c) hybrid where the browser has it, else X25519 | no stable browser has it, so this is dead code today; the requester could not know in advance which a submission will use. Rejected for v1; becomes the upgrade path |

- RL-20: suite 1 of the format is HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256) (`0x0020`),
  HKDF-SHA256 (`0x0001`) and AES-256-GCM (`0x0002`); ChaCha20-Poly1305 of A7 is not in WebCrypto. The suite is a
  field of the pinned form (`kem`), never chosen by the server or the page. A later suite 2 (`MLKEM768-X25519` =
  X-Wing, `0x647a`) is added when the WebCrypto hybrid KEM ships enabled by default in Chromium, Firefox and Safari;
  the requester then chooses it per link (no negotiation, no downgrade: the pin fixes the suite).
- What the gap means: a "harvest now, decrypt later" attacker who stores a submission (`enc`, `ct`) and later has a
  quantum computer can recover the X25519 ephemeral key from `enc`, but the shared secret also needs the requester's
  public key, which is only inside the form sealed under `K_form` (AES-256, from the link). So the attacker needs the
  stored submission **and** the link (and the password, if any). The server alone, a database backup or a network
  recording are not enough. A malicious server that also learns the link (it serves the page) is not covered.
  Requesters should rotate secrets received this way when they matter long term (cli.md says so).
- Re-evaluate at every phase gate (OI-11 stays open with this decision recorded).

## 3. Link format (RL-5)

```
id      = random(16)                         # request id (128 bits)
K_link  = random(32)                         # link key
mode    = 0x01 (v1, no password) | 0x02 (v1, with password)
pin     = H(LABEL("request-pin") ‖ H(terms) ‖ H(form))    # 32 bytes, over the exact encodings of §4
L       = mode ‖ id ‖ K_link ‖ pin           # 81 bytes
URL     = <origin> "/request/#" base64url(L) # RFC 4648 §5 without padding: 108 characters
```

- RL-5: the whole link secret, id included, is in the fragment (as SL-5): the page request is the same for every
  link and no log sees the id. The parser accepts exactly 108 base64url characters (no padding, no other
  characters, unused trailing bits zero), a known `mode` and nothing else (`requestlink.ErrLink`).
- RL-1 (pin, the link's fingerprint of the requester's key): `pin` commits to the terms (id, password flag,
  created, expires, max_submissions) and to the form (suite, the requester's public key, purpose, fields). The page
  refuses everything whose terms or form do not hash to the pin of its link. A server cannot substitute the key or
  change purpose, fields, expiry or limit, **even if it also holds the link and the password** (a link holder knows
  `K_form` and could seal a form of its own; the pin in other copies of the link still differs; M7 A2, sanity S1).
  The submitter trusts the link as delivered: whoever can change the link itself (the channel it travels over)
  controls the request. The pin is not shown to the submitter; there is nothing to compare it with.

## 4. Key schedule, terms and form (RL-6 … RL-9)

```
if mode = 0x02:
    P    = PBKDF2-HMAC-SHA-256(UTF-8(NFC(password)), LABEL("request-password") ‖ id, 600 000, 32)   # 1…1024 bytes
    ikm  = K_link ‖ P
else:
    ikm  = K_link
okm      = HKDF(ikm, salt = id, info = LABEL("request-key") ‖ mode, L = 64)
K_form   = okm[0:32]                                   # form key (CAEAD-GCM, 01 §4)
A        = okm[32:64]                                  # access secret, sent with every fetch and submission
V        = H(LABEL("request-access") ‖ A)              # verifier, stored by the server

(sk, pk) = X25519 key pair, fresh per request           # suite 1 (RL-20)
terms    = { v: 1, id: bytes(16), password: bool, created: uint, expires: uint, max_submissions: uint }
form     = { v: 1, kem: 1, pk: bytes(32), purpose: text, fields: [ { name: text, concealed: bool } ], pad: bytes }
blob     = CAEAD-GCM.Seal(K_form, "request-meta", terms, CBOR(form))
```

- RL-6, RL-7: as SL-6, SL-7 with their own labels: password normalised to NFC, never trimmed, the empty password is
  mode 0x01; `K_form` and `A` are independent HKDF outputs, `V` a hash of `A`; parameters are constants of format v1
  (SL-2 applies). Why the password is bound to `K_link`: as 08 §3 (M7 W1–W3 repeat M6 W1–W3).
- What the password protects here: a submitter cannot read anything, so the password is not about confidentiality
  of submissions (they are encrypted to `pk` in every mode). It keeps link observers from seeing the purpose and the
  field names and from submitting at all, and it lets the requester send the link and the password over two
  channels. An honest server counts wrong access secrets and locks the request after 10 (RL-12).
- RL-8 (terms): deterministic CBOR, at most 256 bytes, exactly these keys, `v = 1`, `max_submissions` 1…10,
  `created < expires ≤ created + 30 days`. The terms are the AD of the blob and the server parses them to enforce
  expiry and limit (RL-10); the page hashes exactly the bytes it received and never re-encodes.
- RL-9 (form): deterministic CBOR; `kem = 1` (the only suite of v1); `pk` 32 bytes, not a point of small order;
  `purpose` 1…1000 bytes; 1…16 fields, `name` 1…200 bytes and unique within the form, all text NFC; `concealed`
  says whether the page masks the input (a password field) and the requester's client hides the value until
  revealed; `pad` zero bytes so that `|CBOR(form)|` is a multiple of 256, at most 4096. Unknown keys are rejected.
  Files are not part of v1 (OI-50 applies to request links as well).
- Page checks before showing the form (in this order, all failures show "the request was changed or the password is
  wrong" and no form): terms decode strictly, `terms.id` = link id, `terms.password` = (mode = 0x02); CAEAD-GCM.Open
  with the received terms bytes as AD (a blob longer than 4096 + 60 bytes is refused before decrypting);
  `H(LABEL("request-pin") ‖ H(terms) ‖ H(form))` equals the link's pin (compared in constant time); the form decodes
  strictly and its key is not of small order (the page probes it with an X25519 exchange that WebCrypto refuses for
  the all-zero result). Expiry and limit are shown from the authenticated terms, never from server responses.

## 5. Requester state (RL-2, RL-4)

```
state    = { v: 1, sk: bytes(32), vault: bytes(16), terms: bytes, form: bytes }   # terms and form: the exact encodings
wrapped  = Wrap(AK_e, "request-sk", { account, ak_epoch: e, request: id }, CBOR(state))
stored   = CBOR({ ak_epoch: e, wrapped: bytes })                                    # what the server keeps
```

- RL-2: the target vault exists only inside the wrap; the server never learns it. Any device of the account that
  holds AK of epoch `e` (current or through the `ak-prev` chain, 02 AK-4) processes the inbox. The AD names the
  account and the request, so the server cannot hand a wrap of one request to another (or another account's wrap).
- On reading the state the client checks: the stored value decodes strictly, the wrap opens under `AK_e` with that
  AD, the state decodes strictly, its `terms` decode as RL-8 with `terms.id` = the request id, the `form` decodes as
  RL-9 and `sk` belongs to `form.pk`. The pin is recomputed from `terms` and `form`.
- RL-4: the requester's client discards nothing on its own; the server deletes the wrap with the request row 30 days
  after the request ended (RL-13). After that, pending submissions are unreadable.

## 6. Submission (RL-3, RL-11)

```
payload  = { v: 1, values: [ text ], pad: bytes }        # values[i] answers form.fields[i]
enc, ct  = HPKE.SealBase(pk, info = LABEL("request") ‖ id, aad = pin, pt = CBOR(payload))   # suite 1, single shot
```

- The page encodes `payload` canonically: exactly one value per field, in form order, each NFC (the page normalises
  what was typed), at most 8192 bytes; `pad` zero bytes so that `|CBOR(payload)|` is a multiple of 256, at most
  16 384. An empty value is allowed (a field the submitter leaves blank). `enc` is 32 bytes, `ct` at most
  16 384 + 16.
- RL-11 (requester checks before showing a submission): HPKE.Open with `sk`, the same `info` (request id) and `aad`
  (pin from the state) succeeds; the payload decodes strictly (canonical CBOR, exactly these keys, `v = 1`, as many
  values as fields, limits, NFC, zero pad). A submission that fails is shown as "damaged" with nothing of its
  content and can only be discarded.
- RL-3 (unauthenticated): base-mode HPKE authenticates nobody. The requester's client labels every submission
  "unconfirmed: anyone with the link could have sent this" and imports it only on the user's explicit confirmation
  as a normal revision authored by the requester (04). Duplicates (the same `enc` in the inbox) are flagged; a
  server that replays a submission the requester already imported and deleted is not detected (server-enforced
  limit, M7 L2).

## 7. Server (RL-10 … RL-16)

Connect service `symbolon.v1.RequestLinkService` (api/symbolon/v1/requestlink.proto), tables `app.request_links` and
`app.request_submissions` with RLS and FORCE (migration 00017; renumber at merge). Mounted only when
`SYMBOLON_REQUEST_LINKS=on` and the server serves the page (`SYMBOLON_SHARE_DIR`); off by default (konzept 1.1).

| RPC | Privilege | Effect |
|---|---|---|
| `CreateRequestLink(id, terms, blob, verifier, state)` | `account.write` | stores a request of the caller's account |
| `ListRequestLinks(after, page_size)` | `account.read` | the caller's requests: state, times, limit, number of submissions received and pending, failed attempts; never blob, verifier or state |
| `GetRequestInbox(id)` | `account.read` | the stored `state` of one request and its pending submissions (`seq`, received time, `enc`, `ct`) |
| `DeleteRequestSubmission(id, seq)` | `account.write` | removes one submission (after import or discard) |
| `RevokeRequestLink(id)` | `account.write` | ends the request now: blob and verifier are deleted, no more fetches or submissions; pending submissions stay |
| `OpenRequestLink(id, access)` | public | the page's first fetch: returns `terms` and `blob` |
| `SubmitRequestLink(id, access, enc, ct)` | public | stores one submission |

- RL-10 (create): the server parses `terms` with the clients' strict decoder (`core/requestlink.ParseTerms`) and takes
  `expires` and `max_submissions` from it; it requires `terms.id` = the request id, `expires` in the future and at
  most 30 days plus one hour ahead of its clock, `|blob|` 60…4096 + 60, `|verifier|` = 32, `|state|` at most
  8192. An existing id is a conflict. At most 32 open requests and 128 request rows (any state) per account.
- RL-12 (open and submit, atomic): in one transaction the row is locked; a request that does not exist, is revoked,
  used up, locked or expired is "not found" (one error for all); otherwise the hash of `access` is compared with the
  stored verifier (SHA-256 of both sides, as SL-11). A wrong value increments the failed-attempt counter and returns
  "permission denied"; at 10 the request locks (blob and verifier deleted). Open counts nothing else. Submit with
  the right value appends the submission with the next `seq` and the server's time; if it was the last allowed one,
  blob and verifier are deleted **in the same transaction**, so two concurrent submissions to a one-shot link store
  one. `|enc|` = 32, `|ct|` 272…16 400 (a padded payload of 256…16 384 bytes plus the tag).
- RL-13 (expiry and retention): a request is never served or submitted to at or after `expires`; every create, list
  and public call runs a bounded purge (at most 100 rows) and the server purges every 5 minutes: expired requests
  lose blob and verifier; rows (with their state and every pending submission) whose end lies more than 30 days in
  the past are deleted.
- RL-14 (revocation): as SL-14; pending submissions remain readable by the requester until deleted or purged.
- RL-15 (rate limits): `OpenRequestLink` and `SubmitRequestLink` share the per-address limit of `OpenShareLink`
  (10 at once, then one per 6 s) on top of the general public limit.
- The inbox is read only through an audited database function (`app.request_inbox`); the wrapped state and the
  submission ciphertexts are columns the runtime role cannot select directly (as the share-link ciphertext).
- RL-16 (logging and audit): as SL-16: no ids, access values, verifiers, terms, blobs, states, `enc` or `ct` in
  application logs; the audit trail records create, revoke, open, submit, inbox reads, deletions and the lock with the owner
  and a 32-bit `log_ref`; no IP addresses are stored.
- Storage bound per account: 128 rows × 10 submissions × (16 400 + 32) bytes ≈ 21 MB, plus states and blobs.
- A stored submission pings the devices of the request's owner (17 NT-1, content-free, trigger in migration 00017).
- Account deletion (05 §15.1) deletes the account's requests and submissions (trigger on `deleted_at`). The server
  export (EX-1) lists the account's request links: 8-hex log reference, times, limit, counts and state, nothing of
  the link (migration 00019).

## 8. Submitter page (RL-17 … RL-19)

The page `symbolon-request` is built from the same package as the share page (`share/`, second entry point) with
the same rules (08 §6, §7): TypeScript, no runtime dependency, only WebCrypto (PBKDF2, HKDF, HMAC, AES-GCM, X25519,
SHA-256), DOM and `fetch`; own strict CBOR decoder and a canonical encoder for the payload.

1. Load `/request/` (static: `index.html`, `request.js`, `request.css`). Parse the fragment (RL-5), then remove it
   from the address bar and the history entry.
2. RL-17: nothing is fetched before the submitter clicks "Open request" (with a password: submits the password
   form). Derive `K_form` and `A`, `OpenRequestLink(id, A)`, check as §4, render purpose, validity ("open until …,
   at most N submissions") and one input per field (`concealed` → `type=password` with a "show" toggle; else a text
   area). The page says who can read the answer: "only the person who sent you this link; the server stores it
   encrypted", and that nothing is sent before "Send".
3. "Send" encodes and seals the payload (§6) and calls `SubmitRequestLink(id, A, enc, ct)` once. Success clears the
   inputs and says "sent; you can close this page". Errors as 08 §6 step 5 ("not found" → expired, used up or
   revoked).
- RL-18 (headers): as SL-18 with `script-src <origin>/request/request.js`, `style-src <origin>/request/request.css`
  and `connect-src` exactly the two procedures `…/RequestLinkService/OpenRequestLink` and
  `…/RequestLinkService/SubmitRequestLink`; `Permissions-Policy` additionally denies `clipboard-write` (the page
  writes nothing to the clipboard). `index.html` repeats the policy as `<meta>`, loads its two assets with SRI.
- RL-19 (rendering, inputs): DOM only with `createElement` and `textContent` (Trusted Types without a policy), inputs
  with `autocomplete="off"`, `spellcheck="false"`, `autocapitalize="off"`; no storage, no third-party code, exactly
  the two requests, both after a click.
- The build (`share/build.sh`) produces both pages; `share/SHA256SUMS` lists all six files; `make share-verify` checks
  them. The server loads the request page from `SYMBOLON_SHARE_DIR` only when request links are enabled.

## 9. Native client

`symbolon request-link create|list|revoke|inbox|accept|discard` (docs/cli.md): create builds terms, form and state
(target vault: the personal vault or `--vault`), uploads them and prints the URL once (the password is not stored);
`inbox` opens the state and every pending submission and shows them as unconfirmed, values concealed unless
`--reveal`; `accept` shows one submission and, after confirmation, writes it as a new item into the target vault
(title = purpose, unless `--title`) and deletes it at the server; `discard` deletes one without importing.

Go: `core/requestlink` (format, key schedule, Create, the Go submitter used by tests and the harness, state and
inbox), `core/crypto` (`RequestKey`, `RequestSeal`, `RequestOpen`: HPKE suite 1). Test vectors:
`spec/test-vectors/request-link.json`, checked by Go and by the page's tests.

## 10. Email confirmation and SMTP (specified only, OI-17)

Decision (2026-11-24): **no SMTP in the API server.** The server runs with egress denied (konzept §10, betrieb:
only Postgres); an SMTP client there would need outbound connections, mail credentials and the recipients' email
addresses, all for a gate the server enforces only (SL-3, as expiry). Email confirmation is therefore specified
for a separate, optional process and not implemented:

- `symbolon-mailer`: its own process and network namespace with egress to one configured submission server
  (STARTTLS required); it reads a queue table through a database role that can only select and delete queue rows.
  Off unless installed; the API server never sends mail itself.
- Address storage without hashes: the sender's client seals the address under a key from the link,
  `E = CAEAD-GCM.Seal(HKDF(K_link, id, LABEL("share-mail")), "share-mail", {id}, address)`, and the server stores
  only `E`. The page sends the derived key `K_mail` with its request for a code; the server opens `E`, queues a
  6-digit code for that address and keeps `H(code)` for 10 minutes; open requires the code in addition to `A` (5
  wrong codes lock the share). The server learns the address only when the recipient asks for a code, never at rest,
  and keeps no hash of it after the code expired.
- For request links the same gate confirms a submitter's address; it does not authenticate the submission (RL-3):
  a server can skip the check.
- Format changes needed: `mode 0x03/0x04` (with email, without/with password) in both link formats; reserved, not
  accepted by v1 parsers. Implementation waits for an owner decision (OI-17) after AP 3.9.

## 11. Formal model M7

`formal/m7-request-link.pv` (ProVerif). The server is the Dolev-Yao attacker and receives the id, terms, blob, `V` and
the wrapped state of every request and every `A`, `enc` and `ct` a submitter sends; links travel to submitters over
a private channel, passwords over another. AK is a private name of the requester's account. Results in
`formal/README.md` (section M7):

| ID | Property | Expected |
|---|---|---|
| C1 | a submitted secret stays secret against server and network (link not leaked) | proved |
| C2 | a submitted secret stays secret when the link **and** the password leak to the server (another submitter's secret is safe from a link holder) | proved |
| A1 | the requester accepts `(id, vault, x)` only if a submitter of link `id` submitted `x`, unless the link leaked (the server alone cannot submit) | proved |
| A2 | a submitter accepts `(id, terms, form)` only if the requester created exactly that request, even when the link leaked (pin) | proved |
| A3 | the requester files an accepted submission only under the target vault it chose for that request (wrap AD) | proved |
| W1 | password as weak secret: the server alone cannot test guesses offline | proved |
| W2 | password as weak secret: a link holder facing an **honest** server cannot test guesses offline | proved |
| W3 | password as weak secret: link holder **and** server data can test guesses offline | attack (documented limit, as M6 W3) |
| L1 | sender authenticity without excluding leaked links: anyone with the link can submit | attack (RL-3, documented non-property) |
| L2 | injective agreement: the server replays a stored submission | attack (server-enforced limit, §6) |
| S1 | sanity: a page that does not check the pin accepts a server's form with its own key when the link leaked → the secret leaks | attack, as expected |
| S2 | sanity: `pk` stored at the server in clear and an `aad` the server knows → the server alone can submit | attack, as expected |
| S3 | sanity: terms not in the AD and not pinned → the server changes expiry or limit undetected | attack, as expected |
| R1 | reachability: an honest submission is accepted (plain and password link, honest server of W2) | reachable |

All results as expected (ProVerif 2.05, about 2 s). The model found no attack on the protocol; the pin (S1) and keeping
the key and the `aad` from the server (S2) are the design choices the sanity queries show to be necessary.

## 12. Rules summary

RL-1 pin (§3) · RL-2 target vault only in the wrap (§5) · RL-3 submissions unauthenticated (§6) · RL-4 state lifetime
(§5) · RL-5 link format (§3) · RL-6 password normalisation · RL-7 key schedule · RL-8 terms · RL-9 form (§4) ·
RL-10 create · RL-11 requester checks (§6) · RL-12 atomic open and submit · RL-13 expiry and retention · RL-14
revocation · RL-15 rate limits · RL-16 logging (§7) · RL-17 click to open · RL-18 headers · RL-19 rendering (§8) ·
RL-20 suite and post-quantum gap (§2).

## 13. Follow-ups

OI-11 (X-Wing on the page once WebCrypto ships it), OI-17 (email confirmation, §10), OI-170 (desktop and mobile inbox),
OI-171 (org policy key for request links: forbid, require a password, caps; until then team policies do not cover
them), OI-172 (files in submissions, with OI-50), OI-173 (native submitting without the page, like OI-51).
