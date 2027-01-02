# 17 Notifications without content (phase 3, AP 3.8)

Draft 1. A device that opted in receives a **ping** when something it can read changed on the server: "there is
something new, sync". The ping carries nothing: no account, vault, item, event type or count. It only wakes the app,
which then runs the **normal sync** with every check of 03, 04 and 07. The one exception is the **hint** of an open
agent request (NT-24): ciphertext that only the account's devices can open, in a slot that every ping has, so that the
notification of a locked phone can say which agent asks for what. Android receives pings through UnifiedPush
(a distributor app such as ntfy, no Google services); iOS through APNs (§9, specified only). CLI, desktop app and
browser extension get no pings (§10).

Rules are numbered NT-1… . The server-side parts are defence in depth for an honest server and metadata hygiene;
no client decision depends on a ping arriving or not arriving.

## 1. Goals and non-goals

- Shorten the time until a device sees a change: a new share, a new device or key change of the own account (G9),
  an emergency request the owner may want to veto (12), a quorum proposal waiting for approval (13), a confirmation
  request of a new device (05 §3.1).
- **Not** a channel for content. **Not** a security signal: a missing ping proves nothing, a ping proves nothing.
- **Not** on by default: the operator enables pushing (§8), the user enables it per device (NT-6).
- No Google Firebase, no Apple-only design: the wire format is WebPush (RFC 8030, RFC 8291), which UnifiedPush uses
  and which an APNs relay can accept as well (§9).

## 2. What triggers a ping

- NT-1 (events): the server queues a ping for the subscribed devices of every account that can read the new object,
  in the same transaction as the write that creates it. Only these writes count:

  | Write | Accounts pinged |
  |---|---|
  | account-log entry | the account itself |
  | vault-log entry, vault head | members of the vault (server-side mirror) |
  | org-log entry | members of the org |
  | becoming a member of a vault or org (mirror row inserted) | the new member |
  | envelope addressed to an account (AK and SC envelopes, 02 §10), TK envelope (`vault_envelopes`) | the recipient account |
  | confirmation request of a new device (05 §3.1, rendezvous kind `confirm`) | the account |
  | emergency share stored for a trustee (12) | the trustee |
  | emergency request (12) | the owner and every trustee of the setup |
  | veto of an emergency request (12) | the requester and every trustee of the setup |
  | emergency release (12) | the requester |
  | org quorum proposal or approval stored in the relay (13 §2) | owners and admins of the org |
  | access request (AP 3.10, spec/15 §2); its decision is a vault-log grant and a new membership (rows above) | admins of the vault (server-side mirror) |
  | request-link submission (AP 3.9) | the link's owner (trigger `request_submissions_push`) |
  | agent request (AP 4.6, 23 AG-8; created by a registered machine's session) | the agent's owner account (trigger `agent_requests_push`) |

- NT-2 (no other trigger): item blobs and attachment chunks (a head follows them), gossip records (07 §7), sessions,
  access records (05 §15.3), share links, machine requests and pairing rendezvous do **not** queue pings. Gossip
  and access records are written by every sync; pinging on them would make two devices ping each other forever.
  Pairing (05 §3) and machine requests (05 §10) are created **without** a session, so pinging on them would let
  anyone who knows a handle wake the account's phones; the user is at the device that shows the code anyway.
- NT-3 (own writes): the device whose session wrote the object (the session's authority, 05 §17) is not pinged for
  it. Other devices of the same account are.

A sync without local changes writes nothing of NT-1 (it reads logs, heads and blobs and uploads gossip); a ping can
therefore never cause another ping by itself (`TestRule_NT_PingOnlySyncs`).

## 3. The ping

- NT-4 (payload): the plaintext of every ping is `LABEL("push-sync") ‖ slot` (21 + 1113 bytes). The slot holds the
  machine id (16 bytes) and the hint (1097 bytes, 23 AG-29) of the account's newest open, undecided agent request at the
  time of sending, or 1113 zero bytes when there is none or it came without a hint. It is encrypted per
  subscription as a WebPush message (RFC 8291) with content coding `aes128gcm` (RFC 8188): a fresh P-256 key pair
  and a fresh 16-byte salt per message, record size 4096, one record, padding delimiter `0x02`, no padding. The body
  is always 1237 bytes (86 bytes header, 1134 + 1 + 16 bytes record). Implementation: `crypto.WebPushSeal`,
  `crypto.WebPushOpen` (`core/crypto/webpush.go`, test vector of RFC 8291 Appendix A).
- NT-5 (no category): there is no event type, vault, count or priority in the ping. A category would be a server
  claim the client cannot check before it syncs, and the client syncs everything anyway. A filled slot is the statement
  of an agent, not of the server (23 AG-29). The encryption lets only the holder of the subscription's `auth` secret
  (the Symbolon server) produce a message the app accepts: the push service and other local apps cannot (NT-12). It
  also hides from them whether the slot is filled, as the size of every ping is the same.
- Headers: `Content-Encoding: aes128gcm`, `Content-Type: application/octet-stream`, `TTL: 86400`, `Urgency: normal`,
  `Topic: symbolon-sync` (RFC 8030 §5.4: a push service that supports topics keeps only the newest undelivered ping
  per subscription). No VAPID (RFC 8292) in this version (OI-181).

## 4. Subscriptions

- NT-6 (opt-in per device): a device subscribes only after the user switched notifications on in that device's
  settings. Switching off unsubscribes at the distributor and at the server.
- NT-6a (distributor choice, Android): the distributor app learns when and how often this device gets pings and can
  drop or delay them (§7), and any installed app can declare itself a UnifiedPush distributor. The app therefore
  never picks one of several by itself (no "first by package name"): with more than one installed the user chooses
  when switching on, each shown with its name and its package name (any app can choose any name), and nothing is
  registered before that choice; a choice that is not installed is refused. With exactly one installed it is used.
  While notifications are on, the settings show the distributor in use by name and package. The choice is kept for
  rotations (NT-10) and changes only by switching off and on again.
- NT-7 (subscription): `{endpoint, p256dh, auth}` of RFC 8291: the push resource URL the distributor gave the app
  (at most 1000 bytes, UnifiedPush), the app's P-256 public key (65 bytes, uncompressed point) and a random 16-byte
  authentication secret, all generated by the app for this subscription. The server stores one subscription per
  **device authority** (the session's authority, 05 §17): registering again replaces it. A session without an
  authority (WebAuthn, machine) cannot subscribe. At most 32 subscriptions per account.
- NT-8 (endpoint validation, SSRF): the server accepts an endpoint only if it parses as an absolute `https` URL
  without user info and fragment, whose origin (scheme, host, port) is **exactly** one of the origins the operator
  listed (§8), and whose length is 1 to 1000 bytes. `p256dh` must be a valid uncompressed P-256 point, `auth`
  exactly 16 bytes. Rejected input is `INVALID_ARGUMENT`; a server without push is `FAILED_PRECONDITION`.
- NT-9 (unguessable, nothing identifying): the endpoint's topic is chosen by the distributor and the push server
  (ntfy: 14 random characters, UnifiedPush requires enough entropy to be unguessable). The app MUST NOT add account
  ids, handles or device names to anything it sends to the distributor (the UnifiedPush `message` field stays
  unset); the server adds nothing to the endpoint (no query parameters, no headers but those of §3).
- NT-10 (rotation): the app rotates its subscription every 30 days and whenever the distributor reports a new
  endpoint: a new UnifiedPush token (so a new endpoint and topic), a new key pair and a new `auth`, registered at the
  server, which replaces the old one. The app re-registers its current subscription after each unlock (an unchanged
  subscription changes nothing at the server); this also restores a subscription the server dropped (NT-15).
- NT-11 (removal): the server deletes a subscription when its device unregisters, when its authority is removed
  (`removed_at` of the authority, 05 §6), when the account is deleted (05 §15.1), and when the push service answers
  that the endpoint is gone (NT-15).
- NT-22 (distributor failures, Android): the app follows UnifiedPush AND_3.1 for what the distributor reports
  instead of an endpoint, and never moves to another distributor by itself (NT-6a).
  - `REGISTRATION_FAILED` for a token whose endpoint already arrived is ignored (AND_3.1: the registration works).
    Otherwise the token is spent (the next attempt uses a new one) and the `reason` decides: `INTERNAL_ERROR`,
    `NETWORK`, an unknown or missing reason are retried automatically after a backoff (30 s, doubled per failure,
    at most one hour; eight automatic attempts, then at each unlock) once a network is there; `ACTION_REQUIRED`
    (the distributor needs the user, for example a sign-in at its server) is shown and retried at each unlock;
    `VAPID_REQUIRED` is shown and not retried (no VAPID in this version, OI-181): the user picks another
    distributor.
  - `UNREGISTERED` ends the subscription: endpoint and token are dropped, the settings say that the distributor
    unregistered and offer a new choice (switching off and on in one step), and after the next unlock the app
    removes its subscription at the server. A `useDistributor` extra (AND_3.1: the connector SHOULD move to that
    distributor) is ignored: the distributor would choose its successor, which NT-6a leaves to the user.
  - `TEMP_UNAVAILABLE` changes nothing; its optional fallback distributor is ignored (AND_3.1 allows it).
  - While a problem is open the app does not rotate (NT-10); a new endpoint, switching off or switching on clears it.
- NT-23 (deliberate deviations from AND_3.1): the app exposes no service for `RAISE_TO_FOREGROUND` (a MUST of
  AND_3.1). A distributor binds it to lift the app to foreground importance so that it may start a foreground
  service; a ping here only schedules a JobScheduler job (NT-14), which needs no foreground state, and the service
  would be one more exported component that any app can bind. A distributor that fails to bind still delivers the
  broadcast. The app does not use the link activity (`unifiedpush://link`, the system's default distributor): the
  user picks from the installed distributors with name and package (NT-6a). It sends none of the AND_2 extras
  (`application`, `features`): AND_3.1 does not define them and asks distributors to ignore requests with extras
  outside the specification, and a distributor that speaks only AND_2 is out of date; with one no endpoint
  arrives and the settings show that they wait or the failure the distributor reported.

## 5. Client rules

- NT-12 (pings are untrusted): a ping MUST only lead to a normal sync (or, while the app is locked, to a notification of
  NT-13 or NT-24). The app ignores a message whose token is not its current UnifiedPush token, that does not decrypt
  under its subscription keys, or whose plaintext is not `LABEL("push-sync")` and a slot of 1113 bytes. It keeps the
  slot of the last ping for its job (NT-14) and shows nothing of it except through NT-24. Nothing in the client state
  (07) depends on pings; freshness (G6) is checked by the sync it triggers, exactly as for a sync the user started.
- NT-13 (locked app): the app can sync only while unlocked (the device keys are behind the platform's user
  authentication, 07 §2.5). A ping that arrives while the app is locked posts one notification with a fixed text
  ("There is something new. Unlock to sync.") and a fixed id, so any number of pings shows one notification; it
  disappears when the app is unlocked. No content, no count, no sound beyond the platform default for the channel.
- NT-24 (agent request, locked app): if the slot of the ping opens with the app's hint table to a fresh request of a
  known agent (23 AG-30), the locked app posts, in place of the text of NT-13, the agent notification with the
  confirmation code of that request (23 AG-27), the agent's name, the handle, the destination and the purpose, the last
  marked as stated by the agent. On a lock screen that hides sensitive content the system shows the fixed text of 23 §5
  instead, without the code. Whatever does not open leads to NT-13. The code is a comparison aid and no secret; here it
  comes from a hint nobody checked, so the dialog of the unlocked app is what counts. The notification has no action but
  opening the app: a decision needs the unlocked app and the checks of 23 AG-9. The app then shows the request the
  notification named first (23 §5), because the slot holds the newest one (NT-4) and the app lists the oldest first.
- NT-14 (local coalescing): the app schedules the sync as one job with a fixed id (a pending job absorbs further
  pings) that needs network; the job syncs once. A ping while it runs may have come too late for it and is followed by
  one more job.

## 6. Server delivery

- NT-15 (queue, coalescing, rate limits): a write marks the subscription pending (one flag: further writes before
  the ping is sent change nothing). The notifier sends a pending ping once the mark is at least `D` old (default
  5 s, so a burst of writes such as blobs, head and log entry becomes one ping) and the subscription's last ping is
  at least `I` old (default 60 s, the per-device rate limit). A ping is sent once: no retries. Outcomes: a 2xx answer
  resets the failure count; 404 or 410 deletes the subscription; 429 defers the next ping by `Retry-After` (at most
  one hour, default `I`); any other answer, a timeout or a network error counts a failure, and 16 consecutive
  failures delete the subscription. A failed ping is not repeated: the next write queues a new one.
  The marks of an account the operator disabled (05 SV-5) stay and are not claimed until it is enabled again.
- NT-16 (bounds): the notifier claims at most as many pending pings as its bounded queue has room for (64), sends
  with a small number of workers (4), each request with a 10 s timeout and a response body read of at most 4 KiB.
  Several server instances may run notifiers: a claim takes rows that no other claim holds (`skip locked`).
- NT-17 (outbound HTTP): only `POST` to a validated endpoint (NT-8), TLS with the system roots or the operator's
  bundle (NT-21; TLS 1.2 or newer), no proxy from the environment, no redirects, no cookies, no credentials. At
  connect time the resolved address must not be loopback, private (RFC 1918, RFC 4193), link-local, CGNAT,
  unspecified, multicast, broadcast, documentation, benchmarking or reserved space (also IPv4-mapped), unless the
  operator explicitly allows private addresses (a self-hosted ntfy in the LAN, §8). This holds even for a listed
  origin, so a DNS change cannot point the server at an internal service.
- NT-18 (database): subscriptions are readable by the runtime role only without their endpoint and keys (columns
  marked sensitive); endpoint and keys leave the database only through the notifier's claim, which is allowed only
  in a transaction without an account or machine identity. Registration, removal and the delivery bookkeeping go
  through definer functions. RLS and `FORCE` on both tables.

## 7. What a malicious server or push service learns and can do

| Party | Learns | Can do | Cannot do |
|---|---|---|---|
| Symbolon server (adversary of 00) | which devices subscribed, the push origin they use, and when it sends pings (it knew the timing of writes already) | send pings at will (spam), suppress them, send them to the wrong device; put the hint of an agent request into pings again until it is 10 minutes old (23 AG-30) | read or make up a hint (23 AG-28); make the app accept anything: a ping only starts the normal sync (NT-12); suppressing pings delays updates until the next sync on use, as without push (availability, 00) |
| Push service (ntfy server, APNs relay, APNs) | the Symbolon server's address, the subscription's topic, the phone's address and the timing and count of pings (one per coalescing window) | drop, delay or replay pings | read anything (the payload has one size and is encrypted to the app); forge a ping (needs `auth`, NT-5); link the topic to an account (NT-9) except by the timing correlation of a server that serves one known account |
| Distributor app (or an app that declares itself one) | the timing and count of pings for this device, the endpoint | drop or delay pings | read or forge one (the keys stay in the app, NT-5, NT-12); be used without the user's choice while another distributor is installed (NT-6a) |
| Other apps on the phone | nothing (the token is private to app and distributor) | send broadcasts with a guessed token, which the app drops | trigger more than a sync: a forged broadcast would need the token and the keys |
| Network observer | that the Symbolon server talks to a push service at certain times | nothing beyond that | – |

Residual metadata (accepted, documented for operators in `docs/betrieb.md`): the push service sees **when** a
device's account had activity. With a self-hosted ntfy on the operator's own host (the recommended setup) this is
the operator, who learns nothing new. With a public push service (for example `ntfy.sh`), that service learns the
timing pattern of the subscribed devices. Topic rotation (NT-10) limits linking over long periods.

## 8. Operator configuration

- NT-19 (off by default): the server sends no ping and accepts no subscription unless the operator lists the push
  origins it allows (`SYMBOLON_PUSH_ORIGINS`, comma-separated `https://host[:port]` without path). There is no default
  push service. Enabling push gives the otherwise egress-free server (konzept §10) outbound HTTPS to exactly these
  origins; the firewall should allow nothing else. `SYMBOLON_PUSH_ALLOW_PRIVATE=true` permits private addresses for a
  push server in the LAN (NT-17). `D` and `I` are fixed in this version.
- NT-21 (own CA): `SYMBOLON_PUSH_CA` names a PEM bundle that replaces the system roots **for the push client only**
  (a self-hosted push server behind an internal CA; the server image trusts only public CAs). The bundle must hold
  only certificates, at least one, and needs `SYMBOLON_PUSH_ORIGINS`; otherwise the server does not start. Unset, the
  push client uses the system roots (NT-17). Nothing else changes: the origin list, the address check of NT-17 and
  the other outbound rules apply unchanged, and no other connection of the server (Postgres has its own
  `sslrootcert`) uses the bundle. Trusting a CA is the operator's decision about the operator's own outbound
  traffic; a CA that misissues can at worst read or drop pings, which have one size and are encrypted to the device
  (NT-4, §7: the same as a malicious push service).
- The operator's ntfy should require authentication for subscribing to topics other than UnifiedPush topics, and
  allow anonymous publishing only to `up*` topics (ntfy's UnifiedPush setup); a self-hosted ntfy keeps the timing
  metadata in the operator's own hands.

## 9. iOS and APNs (specified only, AP 3.2)

APNs needs a provider key of the Apple developer team that signs the app; a self-hosted Symbolon server cannot hold
it. iOS therefore uses a **relay** that speaks WebPush on one side and APNs on the other:

- NT-20 (relay): the iOS app registers its APNs device token at a relay and receives a WebPush endpoint
  `https://<relay>/push/<random 128-bit id>` (the relay keeps id → device token, nothing else). It registers that
  endpoint with its own `p256dh` and `auth` at the Symbolon server exactly like Android (§4): the server sees no
  difference and needs no APNs code. The relay forwards each POST as a background notification
  (`apns-push-type: background`, `apns-priority: 5`, payload `{"aps":{"content-available":1}}`, the WebPush body in a
  custom key) without decrypting it. The app decrypts and checks it (NT-12) in the background task and syncs.
- The relay is a separate, optional service. Who runs it for the published app (the publisher, so the operator lists
  its origin) and its abuse limits are OI-182. Background pushes are throttled by iOS; a missed ping is caught by the
  sync on use (NT-12). A Notification Service Extension with a visible, content-free notification while locked
  (NT-13) is the alternative if background pushes prove too unreliable.

## 10. CLI, desktop and browser extension

No pings. The CLI syncs on every command, the desktop app on unlock and on use, and the browser extension asks the
desktop app. A long-lived push connection on a desktop would add a listening component and a dependency for little gain.

The desktop app shows notifications of its own computer for what waits for the user: an open agent request (23 AG-9),
which it asks the server for every 5 seconds while unlocked, a confirmation of the SSH agent (09 SA-18) and the pairing
of a browser (14 BX-11). A locked app knows of no agent request; the phone does. The texts are fixed and name no agent,
secret or host, because a lock screen may show them (as NT-13). None is shown while the app has the focus (Linux) or with
the setting `quiet`; it is withdrawn when nothing waits any more, and that of an agent request
also when the app locks. On Linux it goes through the desktop portal, which needs
no permission of the Flatpak, and a click only brings the window to the front; on macOS through the notification center.

## 11. Tests

| What | Where |
|---|---|
| WebPush encryption: RFC 8291 vector, round trip, every rejection | `core/crypto/webpush_test.go` |
| Endpoint validation and SSRF: schemes, origins, user info, lengths, address classes at dial time, redirects | `server/internal/push` |
| Queue, coalescing, own-device exclusion, rate limit, outcomes (2xx, 404/410, 429, failures), one size, label and slot | `server/internal/push`, `server/internal/store` |
| RLS, sensitive columns, definer allowlist, triggers of NT-1/NT-2 | `server/internal/store` |
| A ping only syncs; a sync without changes writes nothing that pings | `testing/harness` (`TestRule_NT_PingOnlySyncs`), `internal/vaultapp` |
| Slot of the newest open agent request (NT-4) | `server/internal/store` (`TestPushClaim`) |
| Hint: who can open and make one, staleness (NT-24, 23 AG-28…AG-30) | `core/agent` (`TestHint`), `testing/harness` (`TestRule_AG_HintForDevicesOnly`), `mobile` (`TestAgentHint`) |
| Android: token, decryption and plaintext checks, forged and replayed messages, locked/unlocked handling | `android/app/src/test` (`PushHandlerTest`, `WebPushTest`) |
| Android: distributor failures of NT-22 (failure after an endpoint ignored, new token, backoff, reasons, unregistration without automatic switch, foreign tokens) | `android/app/src/test` (`PushFailureTest`, `AppViewModelTest.pushReselect`) |
| Android: interop with real distributors (a fake distributor app and ntfy on the emulator) | open: OI-305 |
