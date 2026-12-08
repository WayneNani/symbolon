# 19 Website icons (phase 3, AP 3.11)

Draft 1. Item lists may show the icon of the site an item belongs to. Icons are **cosmetic**: they never decide
anything, never act as a trust signal and never leave a device unless the user switched them on. They come from a
separate, optional program **`symbolon-icons`** that the operator may run next to the Symbolon server: it has no
accounts, no database and no keys, takes nothing but host names and returns small PNG images it has re-encoded
itself. The Symbolon server is never involved.

Rules are numbered IC-1… . Client rules are IC-1…IC-14, the service's IC-20…IC-31.

## 1. Goals, parties and non-goals

| Party | Is | May |
|---|---|---|
| Symbolon server | the adversary of 00 | everything of 00; it is not on the icon path at all |
| Icon service (`symbolon-icons`) | run by the operator, usually the same one as the server; honest but curious, or malicious | see the hosts a device asks for and its IP address; answer with anything |
| Web sites | arbitrary, hostile | serve hostile images, redirects, huge bodies, slow answers; point their DNS at internal addresses |
| Network observer | passive | see the connections of the device to the icon service and their sizes |

Goals:

- **IG1** (R13, BW06/LP03): only the `urls` of items (04 IT-8) produce icon requests, and only the host of each URL
  leaves the device; never a path, query, fragment, port, user info or another field.
- **IG2**: the Symbolon server learns nothing new and cannot make a device send anything to anyone: the icon service
  is configured on the device only, its requests carry no account context, and the server cannot switch icons on.
- **IG3**: the icon service learns the hosts of the devices that opted in and their IP addresses, and nothing else:
  no account, device, session, cookie, item or vault; which item a user looks at is not visible in its timing.
- **IG4** (SSRF): the icon service connects only to public addresses on port 443 over verified TLS; no answer of a
  client, a web site or DNS makes it reach anything else.
- **IG5**: a hostile image harms neither the service nor the client: limits before allocation, decoding by the Go
  standard library only, re-encoding to a fixed-size PNG on the service and again on the client, no image format
  with active content (SVG) at all.

Non-goals: icons for hosts that only declare them in HTML (`<link rel="icon">`, the service parses no HTML), icons
for internal names (IC-2), hiding the host list from the icon service (it needs the hosts to fetch them; IC-13),
icons in the CLI (none) and, for now, in the browser extension and the mobile apps (OI-184).

## 2. Client rules

### 2.1 Which host

- IC-1 (host): the host of an item URL `u` (an element of `urls`, IT-8; nothing else of the item is read) is
  derived as follows. A URL without `://` is read as `https://` + `u` (as 04 AF-3). The scheme must be `https` or
  `http` (URL parsing lower-cases it); any other scheme (`androidapp`, `ssh`, …) has no icon. The host part is
  lower-cased and one trailing dot is dropped. A label that is not ASCII is normalised to NFC, lower-cased and
  encoded as an A-label (`xn--` + Punycode, RFC 3492); this is a subset of UTS 46, and a name that needs more
  mapping yields another A-label, which at worst finds no icon. The result must be a valid **icon host**:
  - 2…127 labels separated by dots, at most 253 bytes;
  - every label 1…63 bytes of `a-z 0-9 -`, not starting or ending with `-`;
  - the last label (TLD) consists of letters only, or is an A-label of 5…63 bytes; so no IP literal (IPv4 in any
    notation, IPv6 in brackets) is ever an icon host.
  Port, path, query, fragment and user info are dropped and never sent. An item's icon host is the icon host of its
  first URL that has one.
- IC-2 (internal names): hosts that are internal or special-use never leave the device: `localhost` and every host
  that is or ends in `.localhost`, `.local`, `.internal`, `.intranet`, `.lan`, `.home`, `.corp`, `.private`,
  `.arpa` (including `home.arpa`), `.test`, `.example`, `.invalid`, `.onion` or `.alt` (RFC 6761, RFC 6762,
  RFC 7686, RFC 8375, RFC 9476 and common private suffixes). Such an item has no icon.
- IC-3 (which items): only live, supported items (IT-9; not trashed, not a directory record) of vaults the device
  reads have an icon host. An item of an **org-owned vault** has one only if the org's policy allows icons (IC-4).

### 2.2 Switch and policy

- IC-4 (org policy): the key `icons` of 13 PO-2 (`"allow"` | `"forbid"`, default `"allow"`) applies to org-owned
  vaults. With `"forbid"` the hosts of their items are never sent and their items show no icon, cached or not. The
  client decides from the policy it validated (`sync.Engine.HeldPolicy`); a vault whose policy is unknown,
  unsupported (PO-4, PO-5) or excludes the device (`device_storage`) counts as `"forbid"` (icons are cosmetic, so
  doubt means no icon). Writers list `icons` in `optional` (13 PO-4): a client that does not know the key predates
  this spec and has no icons, so ignoring the key weakens nothing.
- IC-5 (per device, off by default): icons are off on every device until the user switches them on and enters the
  origin of the icon service (`https://host[:port]`, no path, query, fragment or user info). The origin comes only
  from the user on this device: never from the Symbolon server, an item, a link, an org policy or another device.
  Switching off stops all requests at once and deletes the cached icons.

### 2.3 Requests

- IC-6 (transport): the client talks to the icon service with its own HTTP client: TLS 1.2 or newer with the system
  roots, no proxy from the environment, no cookies, no redirects, no credentials, no session token, no device or
  account identifier, a fixed `User-Agent: symbolon`, `Content-Type: application/cbor`; nothing it shares with the
  connection to the Symbolon server. One request may take at most 30 s; a response above `MaxResponse` (1 MiB) is
  an error.
- IC-7 (request): `POST <origin>/v1/icons` with the deterministic CBOR (01 §12)

  ```
  IconRequest = { v: 1, hosts: [ text ], pad: bytes }   # 1…32 icon hosts, sorted, unique
  ```

  padded with zero bytes so that the encoded request is exactly `RequestSize` = 16 384 bytes (a request of 32 hosts
  of 253 bytes fits). The service rejects every other size, so a network observer sees the same size for every
  request.
- IC-8 (when): the client never requests an icon when the user opens, views or searches an item. It refreshes in
  the background after an unlock, after a sync and when icons are switched on, at most once per hour: every icon
  host of IC-3 without a fresh cache entry (IC-11), sorted, in batches of at most 32. Hosts of all vaults go into
  the same batches; the service learns the device's set of hosts at refresh time, not what the user does with them.
- IC-9 (response): the service answers `200` with

  ```
  IconResponse = { v: 1, icons: [ { host: text, png: bytes } ], pad: bytes }   # icons sorted by host, unique
  ```

  whose length is a multiple of `ResponseBlock` = 16 384 bytes. The client accepts it only if it decodes strictly
  (unknown keys rejected), `v = 1`, every `host` is one it asked for in this request, the hosts are sorted and
  unique and every `png` passes IC-10. A response that fails any check is discarded as a whole and nothing of it is
  cached. A host the response does not name has no icon ("none", cached as such).
- IC-10 (client image check): `png` is at most `MaxPNG` (20 KiB) and starts with the PNG signature; it is decoded
  with Go's `image/png` after `DecodeConfig` confirmed exactly `Size` × `Size` (64 × 64) pixels, and re-encoded by
  the client as an 8-bit PNG (truecolour, with alpha when a pixel is not opaque). Only the client's own encoding
  is cached and handed to the UI, so the bytes the web view decodes were produced by the client's encoder from a
  64 × 64 pixel array.

### 2.4 Cache, display, lock

- IC-11 (cache file): icons are cached per device in the file `icons` beside the client state, sealed like every
  local cache file (07 CS-2, CS-15): `CAEAD(K_state, "client-state", {holder, file: "icons", counter: 0},
  CBOR(Icons))`, stored as `{v: 1, sealed}`.

  ```
  Icons = { v: 1, service: text, entries: [ { host: text, png: bytes, at: uint } ] }
          # service "" = icons off, else the origin as IC-5 normalises it; entries sorted by host, unique;
          # png empty = "no icon"
  ```

  An entry with an icon is fresh while `now < at + IconTTL` (30 days), a "no icon" entry while
  `now < at + NoneTTL` (7 days); a stale entry is still shown until a refresh replaces it. When the file is written,
  entries of hosts that no current item has (IC-3) are dropped, so the file never keeps the host of a deleted item
  or of a vault that left the device. At most `MaxCacheEntries` = 512 entries and `MaxCacheFile` = 12 MiB; a file
  that does not decode, open or validate is discarded as a whole (icons off, empty cache): it holds nothing that
  cannot be set again, and failing to off is the safe direction.
- IC-12 (display): the desktop app hands the UI icons only through its bindings: for a list of item ids, the
  cached PNG of each item's icon host as base64 (IC-3, IC-4 applied again). The UI turns the bytes into a `blob:`
  URL it creates itself (CSP `img-src 'self' blob:`, ui/README.md), shows the image as decoration (`alt=""`, hidden
  from screen readers, the title stays the accessible name) and falls back to the letter avatar. An icon never
  stands in for the host or the title, and no UI treats an icon as proof of a site's identity (a look-alike domain
  can serve a copy of a genuine icon; 14 BX-28 shows the host).
- IC-13 (lock): icons and icon hosts are part of the unlocked session and are dropped on lock (07 KS-5); a refresh
  that is still running when the app locks stores nothing.
- IC-14 (CLI, other clients): the CLI shows no icons and has no icon setting. The browser extension and the mobile
  apps show none yet (OI-184); when they do, they follow IC-1…IC-13.

## 3. The icon service

- IC-20 (program): `symbolon-icons` is a separate program (`server/cmd/symbolon-icons`) in its own
  container and on its **own origin** (e.g. `icons.example.org`), never on the Symbolon server's origin. It has no
  database, no accounts, no sessions, no cookies, no keys and no state on disk; it is not installed by default
  (konzept §1.1). It needs outbound HTTPS to the internet and nothing else; the Symbolon server keeps its egress
  deny.
- IC-21 (endpoints): `POST /v1/icons` and `GET /healthz`; everything else is `404` (unknown path) or `405` (wrong
  method). Responses carry `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and
  `Content-Type: application/cbor` (or `text/plain` for errors, whose body names no host).
- IC-22 (request check): the body must be exactly `RequestSize` bytes (`413` above, `400` otherwise) and decode as
  `IconRequest` under the rules of IC-7: deterministic CBOR, no unknown keys, `v = 1`, 1…32 hosts, sorted, unique,
  each a valid icon host that is not internal (IC-1, IC-2, the same function as the client's). Anything else is
  `400` without details.
- IC-23 (what is fetched): for each host the service tries, in order, `https://<host>/apple-touch-icon.png` and
  `https://<host>/favicon.ico`, and uses the first that yields an image (IC-27). The paths are fixed; nothing of the
  request but the host reaches the URL. It parses no HTML and follows no `<link>`.
- IC-24 (SSRF): the service resolves the host itself and refuses it if **any** address of the answer is not public
  (loopback, RFC 1918, RFC 4193, link-local, multicast, broadcast, unspecified, CGNAT, documentation, benchmarking,
  NAT64, 6to4, Teredo, site-local and the other reserved ranges of 17 NT-17, IPv4-mapped addresses judged as IPv4).
  It then connects only to a checked address (no second resolution, so DNS rebinding between check and connect is
  impossible), and the socket's control hook checks the address once more before `connect`. Only port 443, only
  TLS 1.2 or newer with certificate verification against the host name. Redirects: at most 3, each to an
  `https://` URL on port 443 whose host is a valid, non-internal icon host and whose connection passes the same
  checks; any other redirect ends the attempt. No proxy, no cookies, no `Referer`, no credentials, a fixed
  `User-Agent: symbolon-icons`, `Accept: image/png, image/x-icon`; compressed transfer encodings are not requested.
- IC-25 (limits): per URL at most 5 s in total (dial 3 s); a body above `MaxFetch` (512 KiB) is discarded unread
  beyond the limit; one request takes at most 20 s. At most 8 fetches run at once on the whole service, and at most
  4 of them for hosts whose fetch one client address started (an IPv6 address counts by its /64, as in IC-26); a
  fetch waits for a slot of its client's share and then for one of the service's, first come, first served. A
  fetch exists only while a request waits for it: requests for the same host share it, and when the last of them
  reaches its budget the fetch is given up, waiting or running (its connection is cancelled), and nothing is
  cached; those hosts are answered as "no icon". So the pending fetches never exceed the hosts of the running
  requests (32 × 32), none outlives its requests, and a client whose hosts stall holds at most half of the slots
  while other clients' hosts are fetched. The service accepts at most 32 concurrent requests and answers more with
  `503`.
- IC-26 (rate limit): per client address at most 30 requests per minute (burst 10), kept in memory only as a token
  bucket per address (an IPv6 address shares the bucket of its /64) and forgotten after 10 minutes without
  requests; `429` beyond. Behind a reverse proxy the
  client address comes from `X-Forwarded-For` only when the TCP peer is a configured trusted proxy (as the server).
- IC-27 (images): the type is taken from the first bytes, never from `Content-Type` or the URL: the PNG signature
  or the ICO header (`00 00 01 00`). Everything else — SVG, HTML, GIF, JPEG, WebP, BMP files, cursors — is no icon.
  - PNG: `image/png.DecodeConfig` first; width and height must be 1…`MaxSide` (1024) before `Decode` allocates.
  - ICO: a 6-byte header with 1…32 directory entries of 16 bytes, each naming a data range inside the body. The
    entry closest to 64 px (the smallest of at least 64, else the largest) is decoded; its data is a PNG (as above,
    at most 256 × 256) or a DIB: `BITMAPINFOHEADER` (size 40), width 1…256, height field `2 × h` with
    `h` 1…256 (XOR rows plus AND-mask rows; the sizes in the directory entry are ignored), one plane, 1, 4, 8, 24 or 32 bits per pixel,
    compression `BI_RGB` only, at most 2^bpp palette colours for bpp ≤ 8; the needed byte count (palette, XOR rows,
    AND rows, each row padded to 4 bytes) is computed and checked against the data before anything is allocated.
  - The decoded image is scaled to `Size` × `Size` (box filter on premultiplied colour when shrinking, nearest
    neighbour when enlarging) into a fresh 8-bit RGBA buffer and encoded with `image/png`. Only this encoding leaves
    the service; nothing of the original file (chunks, metadata, ICC profiles, text) survives.
- IC-28 (cache): results are kept in memory only, keyed by host: an icon for 7 days, "no icon" for 1 day, a failure
  (timeout, DNS, TLS, refused address) for 1 hour; at most 10 000 entries, the oldest evicted first. Concurrent
  requests for the same host share one fetch. Only a fetch that finished while a request waited for it is cached
  (IC-25). Nothing is written to disk.
- IC-29 (response): `IconResponse` of IC-9 with the hosts that have an icon, sorted, padded to the smallest multiple
  of `ResponseBlock` the encoding can reach; status `200` also when no host has an icon.
- IC-30 (no identity, no logs): the service never logs a host, a client address, a request body or a header value.
  It logs its configuration at start, errors of its own listener, and once an hour aggregate counters (requests,
  fetches, fetches that never started within the budget, cache hits, refusals by reason). Rate-limit buckets are the only per-address state and stay in memory.
- IC-31 (configuration): listen address, trusted proxies, and for tests only a switch that admits private addresses
  (`SYMBOLON_ICONS_ALLOW_PRIVATE`, refused unless the listen address is a loopback address). TLS is terminated by
  the reverse proxy in front of it (docs/betrieb.md).

## 4. What each party learns and can do

| Party | Learns | Can do | Cannot do |
|---|---|---|---|
| Symbolon server | nothing about icons (no request passes it; whether a device uses icons is not visible to it) | nothing | switch icons on, choose the icon service, read the cache (K_state) |
| Icon service operator (honest) | the icon hosts of the opted-in devices, their IP addresses and refresh times | correlate by IP address and time with the Symbolon server's access log if it runs both (the price of icons; documented in docs/betrieb.md) | learn paths, ports, credentials, other fields, accounts, devices, which item the user opens (IC-8) |
| Icon service (malicious) | as above | serve wrong but well-formed icons (cosmetic; IC-12), refuse service | make the client fetch anything else (IC-6: no redirects), crash or exploit the client's decoder beyond Go's `image/png` on a ≤ 20 KiB, 64 × 64 image (IC-10), hand the web view anything but the client's own PNG encoding |
| Web site | that some icon service fetched its icon | serve any bytes, redirect, stall | reach internal addresses through the service (IC-24), exhaust it (IC-25), get active content to a client (IC-27) |
| Client of the icon service (any address) | the icons of the hosts it names | have the service fetch the two paths of public hosts, e.g. of a wildcard domain it owns that stalls, within IC-25 and IC-26 | reach anything else (IC-23, IC-24), keep fetches running after its requests ended, hold more than half of the fetch slots or starve other clients' hosts (IC-25) |
| Network observer | that a device talks to the icon service, and when | – | learn the number of hosts per request (IC-7) or, beyond 16 KiB blocks, the icons returned (IC-29) |

## 5. Tests

- `core/icons` (strict): host derivation with Punycode and every rejection of IC-1/IC-2, request and response
  encoding with the exact padding, strict decoding of both, the client image check, the cache file; fuzz targets for
  the host function, both decoders and the image check.
- `server/internal/icons`: an `httptest` TLS upstream behind a resolver the test controls: private and mixed DNS
  answers, rebinding (public at check, private at a second lookup that must never happen), redirects to private
  addresses, to `http`, to other ports and in loops, oversized and slow bodies, wrong types (SVG, HTML, GIF),
  decompression bombs (a PNG declaring 100 000 × 100 000 pixels, a zlib bomb), ICO with entries outside the file,
  absurd DIB headers; that no log line contains a host or an address; rate limit and concurrency limits; a client
  whose hosts stall (no fetch outlives its requests, at most its share of the slots, another client's host still
  fetched, a fetch past the budget cancelled and not cached); fuzz targets for the image pipeline and the ICO/DIB
  decoder.
- `internal/vaultapp`: switch and origin, policy `forbid` and unknown policy, refresh throttling and batching,
  discarding of a bad response, lock during a refresh, the bindings' golden file.
- Harness: a malicious Symbolon server is not on the icon path; `TestRule_IC_ServerOutOfPath` checks statically
  that `core/icons` imports no network, transport or sync package (06). That the origin comes only from the icon
  file and that requests carry no account context is tested in `internal/vaultapp` (the fake icon service records
  every header and the connection it was reached on).
