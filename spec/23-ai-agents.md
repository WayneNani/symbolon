# 23 AI agents: approval per use and an egress proxy (phase 4, AP 4.6)

Draft 1. A coding agent (Claude Code, an MCP server, an automation in CI) needs credentials for single API calls. It
should never hold them permanently, and where possible never hold them at all. Two parts:

- **Approval per use** (§2–§5): the agent asks for one secret, for one destination, for a short window; a human
  approves or denies each request on a trusted device of the vault owner's account (desktop dialog, CLI, Android
  app). The request and the decision are signcrypted end to end; the server relays ciphertexts and learns
  only that an agent asked and when.
- **Egress proxy** `symbolon-proxy` (§6): the agent process gets placeholders instead of credentials. The proxy, a
  separate process outside the agent's sandbox, holds the agent's Symbolon identity, asks for the approval and puts
  the credential into the request only on its way to an allow-listed host. The agent process never sees the
  plaintext.

Rules are numbered AG-1… (approval) and PX-1… (proxy); allow rules restrict a secret to methods and paths (AG-16,
PX-13); a broker can mint short-lived tokens (AG-17…AG-19) and SSH certificates for a key that never leaves the agent
side (AG-20…AG-22, PX-14…PX-18); a secret can release TOTP one-time codes whose key never leaves the device
(AG-23…AG-26); a confirmation code lets the human match a dialog to the session that asked (AG-27, PX-19). A hint in
the push ping lets the notification of a locked phone name the request and its code (AG-28…AG-30).
Models: M16 (`formal/m16-agent-approval.pv`, §8), M18 and M18b (§9).
Implementation: `core/agent` (formats, checks; strict package), `core/items` (the agent record, §2.2), `core/sync`
(the device side), `core/machine` (the agent side's account log), `server` (`AgentService`),
`cmd/symbolon` (`agent …`), `internal/agentproxy` and `cmd/symbolon-proxy`, `internal/vaultapp` and `ui/` (desktop
dialog), `mobile/` and `android/` (approval screen of the Android app). User documentation: `docs/agents.md`.

## 1. Parties and goals

| Party | Is | May |
|---|---|---|
| Server | the adversary of 00 | relay, drop, delay, replay and reorder requests and decisions; serve any bundle for a machine id; ping or not |
| Human | the account owner at a trusted device of the account (an active device authority, 02 §3) | approve or deny each request after seeing it (§4) |
| Agent identity | a Symbolon machine identity (MK-1) of the owner's account, held by `symbolon-proxy` or by the CLI (`symbolon agent request`) | sign requests; open decisions addressed to it |
| Agent process | the coding agent itself: untrusted, may be prompt-injected | talk to the proxy (with the proxy token, PX-2); choose handle, destination and purpose of its requests |
| Allow-listed API host | the destination the human allowed for a secret (for example `api.forgejo.example.org`) | receive the credential during an approved window |

Goals:

- **AGG1** (no release without the human): a secret's value leaves the owner's devices only in a decision that a
  device of the owner's account produced after the human approved exactly that request (agent, secret, destination,
  window).
- **AGG2** (binding): a decision is accepted only for the request it answers. The holder of the agent identity
  cannot use it for another secret, another destination, another request or after its window (with the proxy; the
  CLI's plain mode gives the value to the agent, AG-15).
- **AGG3** (server): the server cannot forge or alter requests or decisions, learn values, handles, destinations or
  purposes, or make a device release to a key the human did not register.
- **AGG4** (agent process, with the proxy): the agent process never holds a value. It can use a value only through
  the proxy, only at the allow-listed destination of the decision, only during the window.
- **AGG5** (logs): no value, placeholder resolution, proxy token or request content appears in a log line of the
  proxy, the CLI or the server.

Non-goals: protecting a value against the allow-listed host itself (it receives the credential by design) or
against an API of that host that reflects the credential back (limit L2, §7); confining the agent process (that is
the sandbox's job; the proxy is one of its egress paths); approval through the server alone (no server-side policy
decides anything).

## 2. Agent identity and the agent record

### 2.1 Identity

- AG-1 (identity): an agent identity is a machine identity (02 MK-1, 05 §10): a seed and bundle created by
  `symbolon machine init` in the proxy's (or the agent host's) data directory, with the owner's account fingerprint
  as trust anchor (MS-1). The human registers it with `symbolon agent register` or in the desktop app (§5): the device lists the open
  machine requests, the user types the fingerprint the agent printed (MK-2, MA-1), the device registers the bundle
  at the server (`RegisterMachine`, so the agent can sign in, MA-3) and writes the agent record (§2.2). An agent
  needs no vault grant: it never reads a vault (MK-3 is unchanged).
- AG-2 (sessions): a machine session carries the privileges `machine.read` and `agent.request`. Every machine of
  the account can therefore create requests; only a machine with an agent record gets them shown (AG-6). Revoking
  the machine (`RevokeMachine`) ends its sessions and its open requests (§3).

### 2.2 The agent record (an item of type `agent`)

The human's decisions about an agent live in an item, so that every device of the account sees the same signed,
versioned, rollback-protected record (04 §1, §2, G6) without a new log type:

```
Plain (type "agent") = { type: "agent", title: text, agent: AgentRecord, ?notes, ?tags, ?trashed }
AgentRecord = { id: id,                          # the machine id
                kid: bytes(32),                  # kid of the agent's bundle, compared by fingerprint (AG-1)
                ?expires: uint,                  # Unix seconds; the record is void from then on (0/absent: none)
                secrets: [AgentSecret] }         # 1…64, sorted by handle, handles unique
AgentSecret = { handle: text,                    # [a-z0-9][a-z0-9_-]{0,62}
                item: id,                        # an item of the same vault
                ?field: text,                    # label (or kind) of the field released; absent: the item's value
                hosts: [text],                   # 1…16 allowed destinations, sorted, unique (AG-3)
                ?plain: true,                    # the value may be released to the agent process (mode "plain")
                ?window: uint,                   # longest window in seconds, 1…43200; with plain or broker 1…3600; absent: 300
                ?allow: [AgentRule],             # 1…16 allow rules (AG-16), sorted by path, paths unique; absent: every request
                ?broker: AgentBroker,            # a broker mints a short-lived token instead (AG-17); item is then the zero id, no field
                ?totp: true }                    # one-time codes of the item's TOTP configuration (AG-23); then plain, no field, broker or allow
AgentRule   = { methods: [text],                 # 1…7 of DELETE GET HEAD OPTIONS PATCH POST PUT, sorted, unique
                path: text }                     # a path pattern (AG-16), at most 128 bytes
AgentBroker = { machine: id,                     # the symbolon-broker's machine id (22 BR-1)
                kid: bytes(32),                  # kid of its bundle, compared by fingerprint ('machine approve')
                role: text,                      # an agent role of the broker's policy, [a-z0-9][a-z0-9-]{0,62} (22 BR-38)
                ?ssh: true }                     # the role certifies an SSH key (AG-20); the secret then has no allow rules
```

- AG-3 (host): a destination is a DNS name in lowercase A-label form (Punycode), 1…253 bytes, at least two labels,
  each label 1…63 bytes of `a-z 0-9 -` not starting or ending with `-`, optionally followed by `:port` with port
  1…65535 without leading zeros and not 443 (443 is the default and written without port). IP literals, a trailing
  dot and wildcards are not hosts. The proxy compares hosts byte for byte after this normalisation.
- AG-4 (schema, IT-11): type `agent` allows the keys `title` (required: the agent's name as the human shows it),
  `agent` (required), `notes`, `tags` and `trashed`, and no fields. `agent` is allowed only in type `agent`. A client
  older than this type shows the item as unsupported (IT-9) and never uses it. The record is display and policy
  data only: nothing in it drives a request of the client (IT-8).
- AG-5 (revocation): trashing or deleting the record item revokes the agent for every device: none approves its requests
  any more. A client that trashes or deletes a live record whose accepted revision its own account wrote first revokes the
  machine at the server, unless the server lists it as revoked, and leaves the record as it is if that fails: only the
  end of the machine reaches an approval that is still open (PX-21), and while the record is live the user sees the agent
  and can repeat what broke off. A revoked machine does not come back, so clients
  do not restore an agent record (04 TR-2, HI-8): the user sets the agent up again.
  - The other members of a shared vault write there too, and a record can name any machine. So trashing or deleting a record
    that another account wrote last ends no machine, nor does deleting one from the trash: its revision says who moved it
    there, not whose record it was, and a machine of the own account ended at that moment. No client deletes a record
    by itself (04 TR-3).
  - The list of agents also shows a record in the trash while the server accepts its machine, and prefers a live record of
    the own account to any other for the same machine. Revoking an agent there ends its machine whoever wrote the record.
  - `expires` limits the record (konzept §11: "kurze Gültigkeit"); the device compares it with its own clock.
- AG-6 (lookup): a device uses a record only if (a) the item is live (not trashed, not a tombstone) in a vault the
  device reads, (b) its revision's author account is the device's own account (IT-3), (c) its `id` equals the
  machine id under which the server lists the request and (d) it is the only such live record of that machine id in
  all vaults the device reads (two records are ambiguous: refused). A request of a machine without a record is
  refused without asking the human. "The vaults the device reads" are the personal vault, the own secrets vaults and
  the vaults shared with the account; a vault that an org's policy refuses to the device or that waits for a release
  is left out and does not stop the lookup in the others.
- AG-6a (registration): a device registers only an agent whose requests AG-6 and AG-9 can accept. Before the machine is
  registered it checks that the account may write to the vault, that the machine has no live record in another vault it
  reads (AG-6 d) and that the account itself wrote or checked the title and values of every named item (AG-9).
- AG-16 (allow rules): a secret's `allow` narrows the grant from "any request to the destination" to requests whose
  method is named by a rule (byte for byte) and whose path matches that rule's pattern. A pattern is `/` followed by
  segments separated by `/`: `*` matches one non-empty segment, `**` (only as the last segment) any number of
  segments including none, a literal of `A-Z a-z 0-9 - . _ ~ : @ + , =` (not `.` or `..`) itself; an empty segment
  is allowed only as the last (a trailing slash, which is significant, or `/` alone). The request path is matched
  as it is sent upstream (the escaped path; an empty path is `/`), each segment percent-decoded once. A path that the
  API's router could read differently matches no rule: an empty segment other than the last, a segment `.` or `..`
  (also encoded), an encoded `/` or `\`, a raw `\` or `;`, a `%` after decoding (a second decoding), a control
  character or DEL, an invalid escape. The query and the body are not matched (L6). The device copies the rules
  into the approval (AG-11); the proxy enforces them (PX-13). In plain mode they are advisory, as host and window
  are (AG-15). Without `allow` every request to the destination is allowed, as before.

- AG-17 (broker tokens): a secret with `broker` releases no item value. The device seals a **grant** to the broker
  bundle the record pins and puts it into the approval instead of a value; the broker opens it, mints a token with
  the role's adapter (22 BR-38…BR-44) and seals the token to the agent bundle the grant names. So the credential the
  agent side injects (or, in plain mode, holds) lives only as long as the broker's role allows and at most to the
  end of the window, and the long-lived credential that mints it never leaves the broker host. The device checks the
  broker bundle the server lists for the broker's machine id against the pinned `kid` (`ErrBroker`) exactly as it
  checks the agent bundle (AG-9); a broker the device cannot find among the account's machines refuses the request.
  The human sees the role and the broker (AG-10). `agent register --broker H=MACHINE:ROLE` pins a machine this device
  compared by fingerprint (`symbolon machine approve`). The desktop app takes the `kid` of the machine's grant in the log of a
  vault that only the own account ever held (05 MA-6): a device of this account signed it after that comparison (MA-1). In a
  vault with others, an admin could have granted a machine that this account never compared, so its grants and items do not count.

## 3. Request

```
AgentRequest = { v: 1, account: id, agent: id, request: id,           # request: random 16 bytes, also the server id
                 handle: text,
                 hosts: [text],                                       # 1…16 destinations (AG-3), sorted, unique, ≤ 512 bytes in all
                 mode: "proxy" | "plain",
                 window: uint,                                        # 1…43200 seconds
                 ?purpose: text,                                      # 1…200 bytes, NFC, no control or format (Cf) characters
                 created: uint,                                       # the agent's clock, Unix seconds
                 ?ssh_key: bytes }                                    # SSH wire blob of a fresh Ed25519 public key (AG-20); then one host
ctx_req      = { op: "agent-request", account, agent, request }
envelope_req = SC(agent bundle → identity bundle of the account's current epoch, ctx_req,
                  pad(CBOR(AgentRequest), 1024))
request_hash = H(CBOR(AgentRequest))                                  # over the unpadded encoding
```

`pad(x, n)` is `x ‖ 0x80 ‖ 0x00…` of exactly `n` bytes (the format of 04 IT-2); the receiver requires exactly `n`
bytes, strips the zeros and the one `0x80` before them and decodes the rest. The largest request (handle of 63
bytes, 16 hosts of 512 bytes in all, a purpose of 200) stays under 1024 bytes, one with an SSH key (51 bytes) and its
one host of at most 259 as well (`TestSizesRevealNothing`), so every request envelope has one size and the server learns
nothing from the lengths of handle, hosts and purpose, nor whether a key is present (OI-242).

One request may name several destinations of its secret, so that one approval covers what a tool needs together
(`github.com` for git, `api.github.com` for `gh`). The human sees all of them (AG-10); a secret whose destinations are to
be approved apart is registered under one handle for each.

- AG-7 (agent side): the agent syncs the owner's account log from its pinned trust anchor (MS-1; rollbacks are refused
  with the machine's high-water marks), takes the identity bundle of the current epoch, builds a request with a fresh
  random id and its own clock, signcrypts it padded to 1024 bytes (01 §5, §3 above) and stores it with
  `CreateAgentRequest(request, envelope_req)`. The identity bundle is shared by all devices of the account (02 §1), so
  one envelope reaches every device; the server sees only the clear ctx (account, machine and request ids, which it
  knows anyway).
- AG-8 (server, §3.1): serves the envelope for at most 10 minutes under the request id, bound to the calling
  machine; at most 4 open requests per machine and 32 per account; pings the account's subscribed devices (17 NT-1).

**Hints.** A locked phone cannot open the request envelope: the account identity is behind the platform's user
authentication (07 §2.5). So that its notification can still say which agent asks for what, the agent side sends the
request a second time, under a symmetric key that serves this purpose only:

- AG-28 (hint key): `K_hint = HKDF(ikm = seed of the account identity of the current epoch, salt = the agent's machine
  id, info = LABEL("agent-hint-key"), L = 32)`. Every device of the account can compute it; the agent gets it as
  `hint_key` in every decision, a denial as well (AG-11), and keeps it in its machine state (07 §6). The server never
  has it. After a rotation of the identity (AG-14) the next decision brings the new key.
- AG-29 (hint): `hint = CAEAD(K_hint, "agent-hint", {account, agent}, pad(CBOR(AgentRequest), 1024))`, 1097 bytes, sent
  with `CreateAgentRequest`; without a `K_hint` (before the first decision) the request has no hint. The server puts the
  hint of the account's newest open request into the pings it sends (17 NT-4).
- AG-30 (hint table, locked app): after every unlock and sync the app replaces its hint table `{account, [{agent, name,
  K_hint}]}`, built from the live agent records of the own account (AG-6), and stores it under a Keystore key that
  needs no user authentication; switching notifications off deletes it. It holds no handle, title or value. While locked
  the app opens the slot of a checked ping with it: a known machine id, a hint that opens and decodes strictly (§3),
  `created` within the bounds of AG-9. Then it shows the notification of 17 NT-24, with the confirmation code (AG-27)
  it computes from the request in the hint, otherwise the one of 17 NT-13.
- A hint **decides nothing**. It proves only that the agent (or a device of the account) wrote it, not that the record
  allows the request: approval needs the unlocked app, the request envelope and every check of AG-9, and `request_hash`
  is taken from there (AG-10). No key, value or grant depends on `K_hint`; whoever learns it (the agent identity, L3; a
  rooted phone) can read and make up notifications of that agent, which leads to a dialog only if a valid request
  exists. M16 does not model it.

### 3.1 Server (`AgentService`)

| RPC | Privilege | Effect |
|---|---|---|
| `CreateAgentRequest(request, envelope, ?hint)` | `agent.request` (machine session) | stores an open request (AG-8) and its hint (AG-29); `RESOURCE_EXHAUSTED` over the limits, `ALREADY_EXISTS` for a used id |
| `GetAgentDecision(request)` | `agent.request` | the decision envelope once stored (`ready`), only for the calling machine's own request |
| `ListAgentRequests()` | `account.read` | the open requests of the account: id, machine id, envelope, server time (hints) |
| `PutAgentDecision(request, envelope)` | `account.write` | stores the decision once, only for an open, undecided, unexpired request of the account; `NOT_FOUND` otherwise |

The table holds requests of active machines only (a revoked machine's rows are deleted with the revocation, a
deleted account's with the account), is protected by RLS with `FORCE`, writes go through definer functions, and
rows expire 10 minutes after creation whether decided or not: no call returns or accepts them any more, and the next
request or the hourly run of 05 AU-3 deletes them. The envelope sizes are bounded (request ≤ 16 KiB,
decision ≤ 128 KiB). Nothing here is a security decision: AGG1–AGG3 hold against a server that ignores every rule
of this section.

## 4. Decision

- AG-9 (checks on the device, in order; any failure refuses the request and the human is not asked, AG-31): the device has not
  decided a request with the listed id already (07 CS-20; `sync.ErrAgentDecided`); a record of the listed machine id
  exists (AG-6) and is not expired; the bundle the server lists for the machine (`ListMachines`) has the record's `kid`;
  the envelope opens with the device's identity keys of the current epoch against that bundle and exactly `ctx_req` of
  the listed ids (SC-1…SC-5); the request decodes strictly (exactly 1024 padded bytes, canonical CBOR, no unknown keys,
  the limits above) and names the own account, the listed machine and the listed request id; `created` lies at most 600
  seconds before and at most 120 seconds after the device's clock; the handle is in the record; every host is in that
  secret's `hosts`; mode `plain` only if the secret has `plain`; for a secret with `totp` only mode `plain`
  (`agent.ErrTOTPMode`, AG-23); the referenced item is live in the record's vault, the author account of its current
  revision is the device's own account (as for the record, AG-6 b), the revision is not marked `unchecked` (04 IT-18) and
  the field exists (for `totp`: a TOTP configuration, AG-23); in mode `proxy` its value is at least 16 bytes long (PX-12,
  `agent.ErrShortValue`). In a shared vault another writer could otherwise rename the item or replace its value (for example with a token of an account the writer controls), and
  the dialog would show a title the owner never wrote as authenticated. After a co-writer changed the item, the owner checks
  title and value and saves it in the editor before the agent can use it. Nothing else the owner does with the item counts as
  that check (04 IT-18): restoring, moving and copying do not show the value.
- AG-10 (what the human sees): the agent's name (the record's title, authenticated) with the fingerprint of the bundle
  the record pins (01 §11 of the record's `kid`: the text compared at the registration, AG-1, and printed by
  `symbolon machine init` and symbolon-proxy's start on the agent's host), the request's confirmation code (AG-27)
  with the request to compare it with the output of the agent the human watches, the secret (the referenced
  item's title and field, authenticated and written by the own account, AG-9; for `totp` "one-time code (TOTP) from
  <title>" and that the TOTP key stays on the device, AG-23), every destination host, the mode ("injected by symbolon-proxy" or "plaintext
  to the agent process"), the allowed requests (the secret's rules, AG-16, or "every request to the destination";
  in plain mode marked as advisory), the window, the request time and the purpose **quoted and marked as stated by the agent,
  unverified**. In the dialog the purpose is shown only after AG-9 passed (in a notification also from a hint, AG-30);
  it never changes a decision. Approve and deny need an
  explicit action; there is no default button and no approval that covers more than one request. The answer names
  the request shown by its id **and its `request_hash`**: at the decision the device lists and checks the requests
  again (AG-9) and decides only if the request it re-opens under that id has exactly that hash, otherwise nothing is
  decided (`sync.ErrAgentChanged`) and the client says so. An agent identity can seal several requests under
  one id and the server chooses which envelope it lists; without the hash a human who approved one request could
  release another (another allowed secret, `plain` mode, the longest window). The hash binds the account, the
  agent's machine id, the request id and every parameter (§3). The desktop dialog and
  the Android screen are keyed by the hash: a request swapped while one is shown counts as another request, which never
  takes the place of the one shown by itself (§5).
- AG-31 (refused requests): a request that opened under the record's bundle but asks for a handle, a host or a mode the
  record does not allow (`agent.ErrNotAllowed`) may be shown as refused, so that the human learns why the agent gets
  nothing. An unlocked client raises no dialog and no notification for it (a locked one cannot tell, AG-30), it is not shown beside a request that waits for a decision, and
  cannot be decided (AG-10). What it asked for is the agent's own statement: a client may lead from it to the agent's
  record, but takes nothing over from the request into the record, or an agent could write its own rights and leave the
  human only a "yes". Any other refused request is not shown there: nothing proves that the agent made it.
- AG-27 (confirmation code): `confirm_code = Base32(H(LABEL("agent-confirm-code") ‖ request_hash)[0:5])`, the 40
  bits as 8 Crockford Base32 symbols (the alphabet of 01 §10) in two groups of 4 joined by `-`, for example
  `K7F3-QX9M` (`agent.ConfirmCode`). The agent side computes it over the request it sealed, once
  `CreateAgentRequest` succeeded and before it waits: `symbolon agent request` prints it on stderr with the agent's
  fingerprint (stdout stays the value only, AG-15), symbolon-proxy logs it and names it in its answers (PX-19). The
  device computes it from the request it opened and checked (AG-9), never from anything the server lists, and shows
  it in the dialog (AG-10, CLI `agent list`/`approve`/`deny` and desktop). The Android notification shows it as well, on
  a locked phone computed from the request in the hint, which passed no check of AG-9 (AG-30): a first look that spares
  an unlock for a request nobody expects. The code is no secret, so a notification may hold it; the code in the dialog
  is the one that counts. The server cannot compute it before the
  decision (it knows neither the request nor its hash; `request_hash` appears in the clear ctx of the decision
  envelope only, ctx_dec), and the code would not help it anyway: it cannot make requests and shows nothing to the
  human. Why: one agent identity often serves several sessions (terminals running the
  CLI, agent processes behind one proxy), and name and fingerprint say which identity asks, not which session. With
  the code the human tells the request they expect from one they did not trigger (another session, another process
  that can use the identity, a request swapped in under the shown id) and denies the latter. Construction:
  `request_hash` binds the account, the agent, the request id and every parameter (§3), so equal codes mean the same
  request up to 2^-40 (among the at most 32 open requests of an account, AG-8, two share a code with probability
  below 2^-30); the label separates the code from every other use of the hash (01 §13); 8 symbols are what a human
  compares at a glance for every request (the 28 symbols of a fingerprint are for the one-time comparison of an
  identity). The code is a **comparison aid, not an authenticator**: no decision of the device or the agent depends
  on it, AGG1–AGG3 rest on the signatures and on `request_hash` (AG-10), and M16 (§8) does not model it. An agent can
  make two requests of its own with the same code with about 2^20 attempts; that gains little, because the dialog shows
  the checked secret, destination and mode of the one that is approved. Whoever
  holds the agent identity (L3) makes requests of its own; one that also sees the code the human compares with (it
  reads the proxy's log or the session's terminal) can make a request with the same code with about 2^40 hash
  evaluations within the request's ten minutes, which dedicated hardware can do, and one that controls the output
  the human watches shows any code it likes. Against a stolen identity only revocation helps (AG-5).
- AG-11 (decision):

```
AgentDecision = { v: 1, decision: "approve" | "deny",
                  ?value: bytes,           # approve only: the field value, 1…65536 bytes (absent with a grant)
                  ?grant: bytes,           # approve only, a secret with a broker: envelope_grant (AG-18), not with value
                  ?window: uint,           # approve only: min(request window, the secret's window); for a code also its period's end (AG-24)
                  ?allow: [AgentRule],     # approve only: the secret's allow rules (AG-16), if it has any
                  ?totp: true,             # approve only: value is a TOTP code (AG-25)
                  hint_key: bytes(32),     # K_hint of the agent (AG-28)
                  approver: id,            # the approving device authority
                  at: uint }               # the device's clock
ctx_dec      = { op: "agent-decision", account, agent, request, request_hash }
envelope_dec = SC(identity of the current epoch → the agent bundle with the record's kid, ctx_dec,
                  pad(CBOR(AgentDecision), 69632))                    # 64 KiB + 4 KiB, approve and deny alike
```

  The device stores it with `PutAgentDecision`. A denial is signed too, so the agent can stop waiting; the server
  can still drop it (availability). Every decision payload is padded to the same 69632 bytes (the largest value of
  64 KiB, the largest rule set of about 3 KiB and the other members fit below), so the envelope's size reveals neither approve versus deny nor the
  value's length (L5, OI-242). A device decides a request at most once: it keeps the ids it decided in its client
  state until AG-9 would refuse the request as stale anyway (07 CS-20, OI-240), so a request the server lists again
  within its window is refused without asking the human (CLI and desktop app alike); the server accepts only one
  decision per request.
- AG-18 (grant): for a secret with a broker the approval carries `grant` and no `value`:

```
Grant = { v: 1, account, agent, request, broker: id,   # the ids; broker is the broker's machine id
          bundle: bytes,                               # the agent bundle the record pins (the token is sealed to it)
          role: text, handle, hosts, mode,             # the broker role and the request's parameters
          ?allow: [AgentRule],                         # the secret's allow rules (informative for the broker)
          approver: id, at: uint,                      # the approving device authority and its clock
          until: uint,                                 # at + the granted window
          ?ssh_key: bytes }                            # the request's ssh_key, copied (AG-20): the key to certify
ctx_grant      = { op: "agent-grant", account, agent, request, broker }
envelope_grant = SC(identity of the current epoch → the broker bundle with the record's broker kid, ctx_grant,
                    pad(CBOR(Grant), 8192))
```

  Every grant payload is padded to 8192 bytes; the envelope is part of the signed decision, so its header (sender,
  recipient kid, ctx) is authenticated for the agent side, which cannot open it.
- AG-19 (redemption, agent side): an approval with `grant` is redeemed before it is used. The agent side reads the
  grant's header: the sender must be the identity of the current epoch and the ctx exactly `ctx_grant` of its own
  pending request with some broker id; the recipient kid is the broker's. It posts `{v: 1, agent, request, grant}`
  (canonical CBOR, `application/cbor`) to the broker URL it is configured with (`--broker`, HTTPS, TLS 1.3, no
  redirects) at `/v1/agent` and receives `{v: 1, bundle, token}`. The bundle's kid must equal the grant's recipient
  kid (`ErrBroker`); the token envelope must open with the agent's keys against that bundle and exactly
  `ctx_token = { op: "agent-token", account, agent, request, broker }`, padded to 9216 bytes, decode strictly and
  carry `{v: 1, value: bytes (1…8192; in mode proxy at least 16, PX-12), expires: uint}` with `expires` after the
  decision's `at`. The value replaces the grant; the window becomes min(window, expires − the agent's clock), and a
  token that has ended is refused. Without a configured broker the approval is refused (`ErrNoBroker`). When the broker
  refuses the grant as `restarted` (22 BR-41), the CLI and the proxy (502) say that it restarted around the approval
  and that asking again helps; they do not ask again on their own (`ErrBrokerRestarted`).
- AG-20 (SSH certificates): a secret whose `broker` has `ssh` names an agent role of kind `ssh` (22 BR-38): the
  broker certifies an SSH key instead of minting an API token. The agent side generates a fresh Ed25519 key for
  every request (symbolon-proxy keeps the private key in memory only, PX-16; plain mode writes it, AG-22) and puts
  the SSH wire blob of the public key into the request's `ssh_key`. The device (AG-9) requires `ssh_key` exactly
  when the secret's broker has `ssh` (`agent.ErrSSHKey`, the human is not asked) and only an `ssh-ed25519` key, parsed
  strictly (`ErrInvalid` otherwise, also on the agent side); such a secret has no allow rules (the record does not
  decode with both; `agent register` refuses `--allow` with `--broker-ssh`). The dialog (AG-10, CLI and desktop) shows
  "SSH certificate via broker role R for host H", the broker and the key's SHA256 fingerprint (generated by the agent
  side for this request); in plain mode it says that key and certificate go to the agent process. The grant copies
  `ssh_key` (AG-18); the broker certifies exactly that key, never one from the posted body (22 BR-42; M18b K1, S6).
- AG-21 (SSH token, agent side): an approval of a request with `ssh_key` must carry a grant (a value is refused,
  `ErrSSHKey`). The redeemed token's value (AG-19) must decode strictly as `SSHToken = {v: 1, cert: bytes, hosts:
  [SSHHostRule]}` (canonical CBOR, 22 BR-42): `cert` an OpenSSH certificate of type
  `ssh-ed25519-cert-v01@openssh.com` in canonical encoding (09 SA-26), a user certificate for exactly the request's
  key; `hosts` 1…8 host rules of 09 SA-5 (the role's host keys for the approved host). Anything else is `ErrGrant`.
  The CA, the principals and the validity are left to the server that checks the certificate (`sshd`); the window
  is cut to the token's `expires` as in AG-19.
- AG-22 (plain mode, SSH): `symbolon agent request HANDLE --host H --ssh DIR` generates the key, asks, redeems and
  writes `DIR/id_ed25519` (mode 0600) and `DIR/id_ed25519-cert.pub` (DIR created with mode 0700, as `broker run
  --ssh`, 22 §7); stdout stays empty, stderr names the files, the serial and the end. The host and its host keys are
  advisory here (L1): the agent process holds key and certificate and can log in wherever the CA is trusted for the
  role's principals until the certificate ends.
- AG-23 (TOTP secrets): a secret with `totp` releases a one-time code of its item's TOTP configuration (04 §1.1
  `totp`), never the TOTP key. The record decodes only with `plain` and without `field`, `broker` and `allow`: a code of
  6…8 digits is far too short for symbolon-proxy (PX-12; the oracle of PX-8 would find it in at most 10^8 guesses)
  and lives only one period anyway, so it goes to the agent process only (AG-15). The device (AG-9) refuses a request
  in mode `proxy` for it (`agent.ErrTOTPMode`) and one whose item has no TOTP configuration (`agent.ErrSecretItem`),
  before the human is asked. `agent register --secret H=ITEM#totp@HOST+plain` writes it (`#totp` names the
  configuration, not a field of that label; the CLI refuses it without `+plain`, with `--allow` or `--broker`). The
  dialog (AG-10, CLI and desktop) shows "one-time code (TOTP) from <item title>", that the TOTP key stays on the
  device, the host as advisory and the window as "until the code's period ends, at most W" (W = min(request window,
  the secret's window)).
- AG-24 (the code): when the human approves, the device computes the code with its own clock `now` (RFC 6238 with the
  item's algorithm, digits and period P, default 30 s): the code of the current period if at least 10 seconds of it
  are left (`rest = P − now mod P ≥ 10`), else the code of the next period (`rest + P` seconds left; RFC 6238 §5.2
  verifiers accept one step of clock drift, so it is accepted at once), so that a code never ends before the agent can
  use it. The approval's `value` is the code as ASCII digits, `window` = min(request window, the secret's window,
  the seconds left of the chosen period), at least 1 (for P below 10 seconds the window stays below 20). The code
  is computed at the decision, when the device checks the request again (AG-10), not when it is listed: a human who
  reads the dialog for a minute releases the code of the minute after. Nothing derived from the TOTP key but the code
  leaves the device; the decision is padded to 69632 bytes like every other (L5).
- AG-25 (agent side, TOTP): an approval with `totp` must answer a request in mode `plain` (else
  `agent.ErrTOTPMode`), without `ssh_key` (`ErrSSHKey`), and carry a value of 6…8 ASCII digits, no grant and no
  allow rules (`ErrMalformed`); the window rules of AG-12 hold. A denial with `totp` is malformed.
- AG-26 (using a code): `symbolon agent request HANDLE --host H` prints the code (plain mode, AG-15) and names on
  stderr how long it is valid at most. The agent process holds the code until its period ends: it can submit it
  more than once or for another action of the same account within that period (the nature of TOTP, L9).
  symbolon-proxy never gets a code: the device refuses its request (AG-23; the proxy answers 504 when its wait ends,
  `symbolon agent list` shows the reason), and an approval with `totp` that a device signed anyway is refused by the
  agent identity (AG-25) and answered 403 "the secret is a TOTP code, released only in plain mode".
- AG-12 (agent side): the agent polls `GetAgentDecision` (every 2 s, up to its own timeout ≤ 10 minutes). It syncs the
  owner's account log again, opens the envelope with its keys against the identity bundle of the current epoch and
  exactly `ctx_dec` of **its own pending request** (request_hash over the bytes it sent), decodes strictly, requires
  `approver` to be an active device authority of the account, `window` ≤ the requested window and, for approve, either
  a value (in mode `proxy` of at least 16 bytes, PX-12) or a grant envelope of at most 20480 bytes (AG-18, AG-19), never both,
  and valid allow rules (AG-16) or none; with `totp` the checks of AG-25; a denial carries no value, grant, window,
  rules or `totp`. The payload must be exactly the padded 69632 bytes. It accepts one
  decision per pending request and then forgets the request. Anything else is refused and the request fails (the server
  keeps one decision per request, so waiting longer cannot help; the agent may ask again). The agent waits at most 9
  minutes, one minute less than the server keeps a request.
- AG-13 (window): the window starts when the agent identity holder accepts the decision and ends as soon as its own
  monotonic clock **or** its wall clock says so: the monotonic clock stands still while the host is suspended, the wall
  clock can be set back. The proxy drops the value when the window ends (PX-7). No clock of the server is used anywhere.
  A window over one hour is possible only for a value that symbolon-proxy alone may hold (neither `plain` nor `broker`,
  §2.2): only there can the approval end early (PX-21).
- AG-14 (identity rotation): a request sealed to an older identity epoch does not open on a device that rotated;
  the agent retries after its next account-log sync. A decision signed by a superseded identity is refused (AG-12).
- AG-15 (plain mode): `symbolon agent request` releases into the CLI's process and prints the value (for tools that
  cannot use a proxy). The window and the host are then advisory: the agent process holds the plaintext and can reuse
  it. The record must allow it per secret (`plain`), and AG-10 shows it.

## 5. CLI and desktop

| Command | Who | Effect |
|---|---|---|
| `symbolon machine init …` | agent host or proxy host | creates the agent identity (AG-1) and waits for the registration |
| `symbolon agent register --vault V --secret H=ITEM[#FIELD\|#totp]@HOST[,HOST…][+plain][/WINDOW] … [--allow H=METHOD[,METHOD…]:PATH …] [--broker H=MACHINE:ROLE …] [--broker-ssh H=MACHINE:ROLE …] [--name N] [--expires D] [MACHINE]` | human | fingerprint comparison, `RegisterMachine`, writes or replaces the record in vault V; a value shorter than 16 bytes is refused without `+plain` and noted with it (PX-12); `--allow` adds allow rules to a secret (AG-16; methods are uppercased); `--broker` makes a secret a broker token (AG-17): its `--secret` names no item (`H=@HOST…`), MACHINE is an id prefix of a machine this device compared; `--broker-ssh` likewise for an SSH certificate (AG-20, sets `ssh`; no `--allow`); `#totp` releases one-time codes of the item's TOTP configuration (AG-23; needs `+plain`, no `--allow`, no `--broker`) |
| `symbolon agent list` | human | open requests, checked (AG-9), with the agent's fingerprint and the confirmation code (AG-10, AG-27); refused ones with the reason |
| `symbolon agent approve ID` / `deny ID` | human | shows AG-10 (with fingerprint and confirmation code), asks (approve needs a typed "yes" unless `--yes`), decides (AG-11) |
| `symbolon agent revoke NAME` | human | trashes the record and revokes the machine |
| `symbolon agent request HANDLE --host HOST [--purpose P] [--window 5m] [--timeout 2m] [--broker URL [--broker-ca F]] [--ssh DIR]` | agent host | names the confirmation code and the agent's fingerprint on stderr once the request is stored, before the wait (AG-27); plain mode (AG-15): prints the value (for a broker secret the short-lived token, AG-19; for a TOTP secret the code, AG-26); with `--ssh` writes key and certificate of an SSH broker role (AG-22) |

The desktop app lists open requests on every sync while unlocked and shows one dialog at a time (AG-10) with
"Approve" and "Deny"; nothing is preselected and Escape (or a click outside) closes the dialog without deciding: the
request stays open and that request (its `request_hash`) is not shown again until the next unlock, the next one is. The dialog shows the
agent's fingerprint under its name and the confirmation code (AG-27) with the note to compare it with the agent's
output ("Bestätigungscode … vergleiche ihn mit der Ausgabe des Agenten").

**No request takes the place of the one on the screen by itself** (desktop and Android), or a second click could approve
a request the human never compared. The next one follows only a decision of the human that went through, or their closing
the one shown. If the one shown expired, was decided elsewhere or was swapped, the app says that it is no longer open,
cannot approve it any more and shows another one only after a click. After a decision that failed the same request is
back, armed anew. A list that could not be read changes nothing; the lock takes everything off the screen.

The desktop app also sets up a symbolon-broker (22 BR-1): the machine window with one command for the broker's host, the
fingerprint typed (MK-2), then one secrets vault that only this account ever held (MA-6), whose items it lists before the grant,
because the broker reads them without asking. The view shows each machine that reads a vault, with the roles of its policy (the
one live item titled `policy`), and removes it (`RevokeMachine`, then `revoke` + `rotate`). An agent gets a role of such a
policy: for SSH only hosts of the role, and a window of at most the role's `ttl`. A secret that the human leaves as it is stays
in the record, also when its role has left the policy.

The Android app changes what an existing agent may ask for as the desktop app does, one secret or the expiry at a time
(`mobile.SetAgentSecret`, `RemoveAgentSecret`, `SetAgentExpiry`): only the secret named is written anew and checked
(AG-6a), and only over the revision of the record the human saw (`changed` otherwise). Each change is saved after a question
that names what the agent gains and loses. A new agent and the secrets of a broker are set up elsewhere.

The Android app (OI-243) decides with the same logic (`mobile.AgentRequests` lists every request that passed AG-9, and
beside them the refused ones of AG-31; `mobile.DecideAgent` decides by id and `request_hash` and answers `changed` for another request under the id, nothing
decided). A ping only starts the normal sync (17 NT-12):

- While the app is unlocked, a sync after a ping that finds an open request posts one notification (fixed id) with the
  agent, the secret, the destination and the purpose of the oldest one, all from the checked request (AG-10). While the
  app is locked (it locks when the screen turns off) the same notification comes from the hint in the ping (AG-30) and
  names the handle instead of the item's title; without a hint that opens, the ping shows only the content-free
  notification of 17 NT-13. A lock screen that hides sensitive content shows the fixed text "Ein Agent fragt nach einem
  Geheimnis. Entsperren, um zu entscheiden." instead. The confirmation code (AG-27) comes first in the text, so that the
  collapsed notification shows it; the fixed text has none. The notification has no button to decide. It goes when the
  approval screen took its request over, not with the tap or the unlock alone.
- The human may have compared the code in the notification already, and it need not name the oldest request (17 NT-4).
  So when the approval screen opens (by a tap on the notification, after an unlock without one, on the return to the
  vault list, from the menu), it opens with the request whose code the notification on display has. If that one is not
  among the open requests, the screen says so. Only when nothing at all is open and the human did not tap the
  notification, the app just takes the notification back. On every other screen nothing opens by itself, and on
  an item or in the editor a tap on the notification only leads to a message. The app reads the code from its own
  notification; the intent of the tap, which any app can send, carries no value. The code only picks which checked
  request shows first: the dialog, its code and the second before "Freigeben" stay the same. After a notification was
  dismissed the oldest request comes first, as without one.
- A notification read over the open screen does not replace the request shown either (see above); only a tap on it does.
- After an unlock, a sync, the app's return to the front from the vault list and a tap on the notification, the app
  shows the approval screen (also reachable from the menu, "Anfragen von Agenten"): one request at a time with
  everything of AG-10, the fingerprint under the agent's name and the confirmation code with the note to compare it.
  The screen is keyed by `request_hash`: while it is shown the app lists the requests again every 5 seconds (not user
  activity, like the desktop's poll). "Ablehnen" and "Freigeben" are explicit buttons; nothing is preselected,
  "Freigeben" is armed one second after a request appeared (every time), back and the lock decide nothing. The window
  carries `FLAG_SECURE` like every window of the app.

## 6. The egress proxy `symbolon-proxy`

### 6.1 Decision: an HTTP forward proxy that upgrades to HTTPS, no TLS interception

Two designs were weighed:

1. **CONNECT with TLS interception**: the agent uses `HTTPS_PROXY`; the proxy terminates TLS for allow-listed hosts
   with leaf certificates from a session CA that only the sandbox trusts. It works with unmodified `https://` URLs,
   but it adds a CA private key that can impersonate **every** host to the sandbox, CA distribution into every
   runtime's trust store (Go, Node, Python, Java, curl each differ), certificate generation and the whole TLS server
   side to the proxy, and it must decide what to do with all other HTTPS traffic of the agent (its own model API,
   package registries).
2. **Plain HTTP to the proxy, HTTPS from the proxy** (chosen): the agent addresses allow-listed APIs with `http://`
   base URLs (`http://api.forgejo.example.org/…`) through `http_proxy`; the proxy forwards them as HTTPS to the same
   host with the system roots. No CA, no key that can impersonate anything, no TLS server code, and all other
   traffic of the agent is untouched (the agent's `HTTPS_PROXY` stays unset or points elsewhere).

The cost of (2) is that the tool must accept an `http://` base URL (most API clients and `git` do; the hop from the
agent to the proxy is loopback). A tool that insists on `https://` but can dial a unix socket, as `gh` does, uses the
HTTP socket (PX-20). TLS interception stays an open option for tools that can do neither (OI-241).

### 6.2 Rules

- PX-1 (configuration): `symbolon-proxy --home DIR --listen 127.0.0.1:PORT --token-file FILE --secret
  HANDLE@HOST[,HOST…][/HEADER[,HEADER…]] …` with the agent identity in `DIR` (AG-1) and the token's file of PX-2. Each `--secret` names the hosts the proxy will even ask for and the
  request headers in which the placeholder of that handle may appear (default `Authorization`). Everything not
  configured is denied without a request to the human (deny by default).
- PX-2 (access): the proxy listens on loopback only. It generates a random 128-bit proxy token per start and accepts
  only requests with `Proxy-Authorization: Basic base64("agent:" token)`; it writes
  `http_proxy=http://agent:TOKEN@127.0.0.1:PORT` for the sandbox's launcher to the file named by `--token-file`
  (required): a new file with mode 0600 in that file's directory, renamed over the old one (a symlink there is
  replaced, not followed), removed when the proxy exits. The token never goes to stdout, stderr or the log: a service
  manager sends those to the journal, which the groups `adm`, `wheel` or `systemd-journal` can read. Stdout names
  only the file and the placeholders. Other local processes cannot use the proxy. The token is compared in constant
  time.
- PX-3 (request form): only absolute-form `http://host[:port]/…` requests are proxied; `CONNECT` is answered 405 and
  origin-form 400. The target host is normalised (AG-3) and must be configured for at least one secret, else 403.
- PX-4 (placeholders): a placeholder is the text `symbolon://agent/<handle>`. The proxy looks for placeholders in the
  request line, in every header value and, for `Authorization: Basic …`, in the decoded `user:password`. A placeholder
  in the URL, in a header not allowed for its handle, of a handle not configured or for a host not allowed for its
  handle is answered 400 without asking anyone. Bodies are neither searched nor changed (a placeholder in a body
  stays a placeholder).
- PX-5 (approval): for each handle in a request the proxy needs an accepted decision whose window is still open;
  otherwise it creates a request (AG-7, mode `proxy`, all hosts of the handle's `--secret`, the window from `--window`,
  the purpose from the request header `X-Symbolon-Purpose` or `--purpose`) and holds the HTTP request until the decision
  or the timeout. Concurrent requests for the same handle wait for the same approval. A denial or timeout answers 403 or
  504. At most one open approval per handle. An approval with a TOTP code is refused (AG-25) and answered 403
  (AG-26).
- PX-6 (injection): the placeholder is replaced by the value only in the allowed headers (inside the Basic
  credentials re-encoded); `X-Symbolon-Purpose`, `Proxy-Authorization`, `Proxy-Connection` and hop-by-hop headers are
  removed; `Accept-Encoding: identity` is set. The request goes to `https://host[:port]` with TLS 1.2 or newer and the
  system roots, no proxy from the environment, no redirects followed (3xx answers are passed back), no cookies, a
  30-second response-header timeout.
- PX-7 (window): an accepted value is kept in memory for its handle and the approved hosts only, until the window ends
  (AG-13); then a timer wipes it. Every request works on a copy of its own, taken before anything can wipe the
  held value and wiped when the request ends, so a request under way when the window ends is still answered with the
  replacement of PX-8. The header text handed to the HTTP stack is left to the garbage collector. A value is never
  written to disk.
- PX-8 (responses): exact occurrences of an injected value in response header values and in the body are replaced
  by the placeholder before they reach the agent (a streaming replacement). So are the forms an API echoes when it
  reflects the request: every header value the proxy changed, as a whole, by the value the agent sent; the base64
  credentials of an injected `Authorization: Basic` value (`base64("user:value")`, which contains the value only
  encoded) by those the agent sent; and each of these forms and the value also JSON-escaped (minimal escaping, with
  HTML escaping as `\u003c`, with `/` as `\/`) by the same escape of the replacement. The forms are collected before
  the request leaves. The longest form at a position is replaced; where occurrences overlap, every byte of each of them
  is replaced; the end of the body is searched for the shorter forms when no longer one can complete any more. Trailers
  of the response are dropped. A response with a `Content-Encoding` other than `identity` is answered 502, since it could hide the value
  from the replacement. What is not recognised is limit L2.
  The replacement is also an oracle: the agent process can make the API reflect a text of its choice (a search, an
  error page) and see whether the proxy replaced it, that is whether the text equals the value. PX-12 keeps that
  oracle useless.
- PX-9 (logs): one line per request with time, method, host, handles, outcome (`forwarded`, `denied`, `refused`,
  `timeout`) and status; one line per approval request with handle, hosts and confirmation code (PX-19); at the start
  the agent's machine id prefix and fingerprint; never the path, query, header values, values, placeholders or the
  token.
- PX-10 (limits): request headers ≤ 64 KiB, at most 16 placeholders per request, request timeout 15 minutes (the
  approval wait included), at most 64 concurrent connections.
- PX-11 (process): the proxy runs under another user than the agent, outside the agent's sandbox, so that the agent
  process can read neither the agent identity (DIR) nor the proxy's memory. `docs/agents.md` gives a systemd unit and
  a Podman/bubblewrap setup.
- PX-13 (allow rules): a decision's allow rules (AG-11, AG-16) stay with its value until the
  window ends. Before forwarding, every handle of a request must permit it: its rules (if any) must name the
  method and match the escaped path exactly as it is forwarded, and the request must carry none of the headers
  `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` (which some frameworks take as the method), in any
  case and with `_` in place of any `-` (servers that pass headers on as CGI variables do not tell the two apart).
  Otherwise it is answered 403 without forwarding; within the window this asks no one again. A request outside the
  rules without a held grant asks first (the proxy learns the rules from the decision) and is then refused.
- PX-14 (SSH secrets): `--ssh HANDLE@HOST[,HOST…]` (repeatable) names a secret of an SSH broker role (AG-20) and the
  hosts the proxy will even ask for (deny by default, as PX-1); hosts are AG-3 hosts, a handle is used once among
  `--secret` and `--ssh`. `--ssh-socket PATH` (required with `--ssh`, refused without it) is the socket of the
  proxy's SSH agent, `--agent-uid UID` (repeatable) a further user that may use the proxy's sockets (PX-18, PX-20). The name
  `ssh.symbolon.invalid` is reserved for the endpoint of PX-15: it is not configurable and no `--secret` or `--ssh`
  may name it (`.invalid` never resolves, RFC 6761).
- PX-15 (SSH endpoint): the agent asks for a certificate with `POST http://ssh.symbolon.invalid/v1/ssh?handle=H&host=X`
  through the proxy (with the proxy token, PX-2); the request never leaves the proxy. Only POST (405), only this
  path (404), exactly the parameters `handle` and `host`, each once (400; the host is lowercased); a handle not
  configured with `--ssh` or a host not listed for it is 403 without asking. Otherwise as PX-5, but for one (handle, host):
  within an open window the answer comes at once without a new question; else the proxy generates a fresh Ed25519
  key, asks (AG-7, AG-20; mode `proxy`, `--window`, the purpose from `X-Symbolon-Purpose` or `--purpose`), redeems
  the grant (AG-19), checks the token (AG-21) and loads the certificate (PX-16) before it answers; concurrent
  requests share one approval. The answer is 200 with `{"expires": "<end of the window, RFC 3339>", "socket":
  "<--ssh-socket>", "confirm": "<code>"}` (`Cache-Control: no-store`, the code of PX-19); a denial is 403, no
  decision 504 (both with the code, PX-19), any other failure 502.
- PX-16 (SSH agent): the proxy serves a `core/sshagent` agent (spec/09: read-only protocol, no add, remove or
  lock) with the certificates of its open SSH grants as identities (09 SA-26). Each has the policy: no
  confirmation (the human approved the request), no forwarding (SA-13), no SSHSIG namespace (signatures refused),
  destinations restricted to the `hosts` of its token (SA-5, SA-13): a login needs a session binding (OpenSSH ≥ 8.9)
  to a server that proves one of those host keys, a login without a binding is refused. The private key exists only
  in the proxy's memory: never on disk, in a log or in an answer; the proxy process is not dumpable (09 SA-21). The agent's connection deadlines follow the wall
  clock; windows follow the proxy's clock.
- PX-17 (SSH window): when the window of an SSH grant ends, the proxy drops the grant and reloads the agent without
  its key (a timer, and before every sign request the expired keys are dropped first); a later POST asks again with
  a new key. The certificate itself ends at most at the end of the window (22 BR-42, AG-19).
- PX-18 (SSH socket): without `--agent-uid` the socket is that of the CLI's agent (09 SA-10: directory 0700, socket
  0600, the proxy's own user only). With it (09 SA-27) the directory is 0711 and not writable by group or others, the
  socket 0666, and a connection whose peer UID is neither the proxy's nor a listed one is closed without an answer
  and logged with its UID. Logs (PX-9): the endpoint's request line (outcome `ssh`); one line per certificate with
  handle, host, the key's fingerprint, serial, principals, `valid_before` and the window's end; one line per sign
  request for a loaded key with its fingerprint, user, destination fingerprint, outcome and reason; never the
  certificate, the key or the token.
- PX-19 (confirmation code): when the proxy creates a request (PX-5, PX-15) it logs `approval requested` with
  handle, hosts and the request's confirmation code (AG-27) before it waits; whoever approves compares the dialog
  with that line (`journalctl -fu symbolon-proxy`). An answer that rests on an approval carries `X-Symbolon-Confirm:
  <handle>=<code>`, one header line per handle in handle order, with the code of the request whose approval it used
  (within an open window the request that opened it): forwarded responses, the 403 of a request outside the rules
  (PX-13), the 403 of a denial or of a refused TOTP approval (AG-26) and the 504 of no decision. Answers before a
  request was stored and other failures (502) carry none. The proxy drops a header of that name from upstream
  responses. The SSH endpoint (PX-15) adds `"confirm": "<code>"` to its 200 answer and answers a denial (403) and no
  decision (504) as JSON `{"error": "<text>", "confirm": "<code>"}` (`Cache-Control: no-store`). The proxy sends no
  interim (1xx) answer to bring the code to the agent process before the decision: HTTP clients do not pass those on
  reliably, so the comparison before deciding uses the log; the header tells the agent process (and whoever reads
  its output) afterwards which request an answer rests on. No new endpoint. The code is not request content in the
  sense of AGG5: it is 40 bits of a hash over a request with a random 128-bit id, and the same line names handle
  and host anyway.
- PX-20 (HTTP socket): `--http-socket PATH` (optional) is a unix socket with the access rules of PX-18 (`--agent-uid`),
  for tools that take no `http://` base URL but can talk to a unix socket in place of the host: `gh`
  (`http_unix_socket`), curl (`--unix-socket`). They write plain HTTP/1.1 in origin form to it; the proxy serves such
  a request as the PX-3 request for the host of its `Host` header, with every rule of this section. The peer check
  stands for the proxy token. `CONNECT` is answered 405, a target that is not a path 400. No TLS is terminated, so
  the proxy needs no CA and can impersonate no host to the agent (§6.1); the hop never leaves the machine.
- PX-21 (an approval can end early): while a window is open the proxy checks every 5 minutes whether the approval
  still stands: it syncs the owner's account log in its machine session, which the server ends when the agent is
  revoked (AG-2, AG-5), and requires the approving device to be an active device authority still (as AG-12). Otherwise
  it wipes the value (or drops the certificate) and logs `approval dropped`; the next use asks anew. If the server
  does not answer, the value stays for at most one hour of running time after the last successful check (a suspended
  host uses no value). A dishonest server can hide a revocation or a removed device and so keep an approval open until
  its window ends, no longer.
- PX-12 (no guessable values, OI-244): a value released in mode `proxy` is at least 16 bytes long
  (`agent.MinProxyValue`). The device refuses a proxy request for a shorter value before the human is asked (AG-9),
  the agent identity refuses an approval of one (AG-12), and `agent register` refuses a secret without `+plain`
  whose value is shorter (with `+plain` it notes that proxy requests will be refused). A 4-digit PIN or a short
  password would otherwise fall to the oracle of PX-8 in a few thousand guesses, which one reflected request can
  carry at once. Length is only a floor: the proxy protects values that cannot be guessed, that is random API
  tokens; a human-chosen password of any length belongs in plain mode, where the record says openly that the agent
  process gets it (AG-15, L1).

## 7. Threats and limits

| Threat | Countermeasure |
|---|---|
| Server forges a request (fake agent, fake purpose) | the envelope must open against the bundle whose kid the record pinned (AG-9); M16 Q1 |
| Server substitutes the agent's bundle to receive the value | the record's `kid` (fingerprint compared, AG-1); the device seals to that bundle only |
| Server forges or alters a decision, or answers request A with B's decision | signed by the account identity, ctx binds request id and request_hash (AG-11, AG-12); M16 Q1–Q3, S3, S4 |
| Server replays an old request | `created` window (AG-9), one decision per request at the server and on the device (07 CS-20); a decision for a request the agent no longer waits for is ignored (AG-12); M16 Q2 (injective) |
| Server replays an old decision | ctx names the request; the agent accepts one decision per pending request (AG-12) |
| Compromised agent identity seals two requests under one id; the server lists one while the human reads it and the other at the decision | the answer carries the `request_hash` of the request shown and the device decides only that request (AG-10); M16 Q5, S5 |
| Another writer of a shared vault renames the secret's item or replaces its value | the item's current revision must be the owner's own (AG-9), like the record (AG-6 b), and not hold content that the owner only took over (04 IT-18) |
| Agent process asks for another secret or host than allowed | the record (AG-9) and the proxy configuration (PX-3, PX-4) refuse before the human is asked |
| Agent process uses an approved credential for other operations at the allowed host (delete instead of read) | allow rules in the record (AG-16), carried in the signed decision and enforced by the proxy on method and path (PX-13); M16 Q6; L6 |
| A long-lived API credential is copied out of the agent's reach anyway (logs, a compromised agent host within a window) | a secret with a broker (AG-17): the agent side only ever holds a token the broker minted for the window, at most the role's `ttl`; the credential that mints it stays on the broker host (22 BR-38) |
| Server or a relay redirects a grant to another broker, or a token to another agent | the grant is sealed to the pinned broker kid and names the agent bundle; the token is sealed to that bundle and bound to the request by `ctx_token` (AG-18, AG-19; M18) |
| A leaked grant is redeemed twice, or after its window | the broker keeps a replay entry per request until `until`, refuses a grant outside its window and, because the entries live in memory, every grant approved before or less than two minutes after its own start (22 BR-40, BR-41) |
| A long window outlives the reason for it: the agent is revoked, the phone that approved is lost | PX-21: checked every 5 minutes, at most one hour without an answer of the server; `TestRule_PX_RevocationEndsWindow` |
| Agent process hides a path from the rules (`..`, encoded `/`, `//`, `;`, double encoding, a method-override header) | AG-16 refuses such paths outright, PX-13 refuses override headers |
| Agent process exfiltrates through a non-allow-listed host | PX-3 (deny by default); the value never enters the agent process (AGG4) |
| Server lists a decided request again within its window (approval fatigue) | the device keeps the decided ids in its client state (AG-11, 07 CS-20) and refuses the request without asking (`sync.ErrAgentDecided`) |
| Server compares envelope sizes (approve vs deny, which secret) | requests and decisions are padded to one size each (§3, AG-11) |
| Agent process uses the echo redaction as an oracle (makes the API reflect guesses) | PX-12: no value shorter than 16 bytes in mode `proxy`; random tokens only (L2) |
| Agent process writes a misleading purpose ("routine check") | AG-10: marked as unverified, the authenticated facts (agent, secret, host, window) come first |
| Server or push service makes up a notification to lure the human into an approval | a hint opens only under `K_hint`, bound to the agent, and only for 10 minutes (AG-28…AG-30); it decides nothing, its code neither: the dialog after the unlock shows only requests that passed AG-9, and says so if the one of the notification is not among them (`TestRule_AG_HintForDevicesOnly`) |
| Agent process floods the human with requests | 4 open requests per machine at the server, one open approval per handle in the proxy |
| Other local processes use the proxy | PX-2 token, kept out of stdout and the journal (only the proxy's user reads the token file) |
| The network between agent and broker (or the agent process) has another SSH key certified than the one the human saw | the key travels in the signed request (fingerprint in the dialog, AG-10, AG-20) and, sealed to the broker, in the grant; the redemption has no key; the agent side refuses a certificate for another key (AG-21; 22 BR-42; M18b K1, S6) |
| Agent process uses the proxy's SSH agent for another server, for forwarding or for signatures | PX-16: only servers that prove a host key of the role (session binding), no forwarding, no SSHSIG; principals and options are the role's (22 BR-38); in plain mode advisory (AG-22, L1) |
| Another local user uses the SSH agent socket | PX-18 (09 SA-10, SA-27): peer UID check, only the proxy's user and the listed UIDs |
| The agent (process or identity) wants the TOTP key of a secret, to make codes without asking | the device releases a code computed at the approval, never the configuration (AG-24); tested on the decision payloads and the envelopes the server stores (`TestRule_AG_TOTPKeyStaysOnDevice`) |
| The agent asks for a TOTP code through the proxy, or a device signs a code for a proxy request | refused on the device before the human is asked (AG-23) and by the agent identity (AG-25); a code is too short for the proxy's redaction (PX-12) |
| Another session or process that uses the same agent identity asks at the same time as the one the human expects, and the human approves the wrong dialog (or a request they did not trigger at all) | the dialog shows the agent's fingerprint and the confirmation code of the checked request (AG-10, AG-27); the agent side shows the same code for its own request (CLI stderr, proxy log and `X-Symbolon-Confirm`, PX-19); a request swapped in under the shown id has another code (`TestRule_AG_ConfirmCodeMatches`); while its notification stands, the phone shows the request it names first, and no other one takes the place of the request on its screen by itself (§5). A comparison aid only: no help against a holder of the identity that sees the code the human compares with and grinds 40 bits, or that controls that output (L3) |
| A code released near the end of its period ends before it reaches the agent | the next period's code once fewer than 10 seconds are left (AG-24) |
| An SSH certificate outlives the approval | valid before = now + min(ttl, the rest of the window) (22 BR-42); the proxy drops the key at the window's end (PX-17); open sessions: L8 |

Limits:

- **L1** (plain mode): with `agent request` the agent process holds the value and can reuse it anywhere (AG-15).
- **L2** (allow-listed host): during an open window the agent can send any request to the allow-listed host with the
  credential (that is the grant), including requests that store data under that credential or make the API echo it.
  PX-8 removes the echoes it knows (the value, the injected header value, the Basic credentials, their JSON escapes)
  and nothing else: the value base64-encoded on its own or at another offset, percent-, HTML- or `\u`-escaped
  beyond the JSON forms of PX-8, only a part of the value (an answer cut off or a byte range within an echo), split
  across a chunked or otherwise transformed body, hashed, reversed, or in a
  compressed body the API sends although `Accept-Encoding: identity` asked for none (refused only when it declares
  `Content-Encoding`). An allow-listed host that wants to leak the credential to the agent can always do so.
  The replacement itself tells the agent whether a reflected text equals the value (PX-8); PX-12 makes that useless
  only for values that cannot be guessed. Grant API tokens with the narrowest scope the API offers, all the more for a
  window of hours: it is the time a misled agent has.
  Allow rules (AG-16, PX-13) narrow "any request" to the methods and paths the human named.
- **L6** (allow rules): the proxy sees the method and the path only. Within an allowed rule the agent chooses query
  and body; an API that takes the method from the query or the body (`_method=DELETE` in a form, some RPC styles),
  that serves several operations under one path (GraphQL, JSON-RPC) or whose router maps paths differently from
  AG-16 (case folding, a suffix like `.json`, matrix parameters) can do more than the rules say. Rules are as good
  as the API's routing is plain; for such APIs allow the narrowest paths and prefer GET and HEAD.
- **L7** (broker tokens): a token lives as long as the service makes it live. Forgejo tokens are deleted by the
  broker after their end (22 BR-43); Proxmox VE and Cloudflare tokens end at the service itself at the end of the
  broker's window (rounded up to a second; PVE `expire`, Cloudflare `expires_on`) and are deleted afterwards; a
  GitHub App installation token and an OAuth 2.0 access token (client credentials or refresh token grant) live until
  the service's own expiry (one hour for GitHub, the IdP's `expires_in`, 30 minutes for Home Assistant), even though
  the proxy stops using them at the window's end. In plain mode the agent process holds the token until then. The
  broker host holds the long-lived credentials (22 §1.1), for the refresh token grant a refresh token that the IdP
  must not rotate (OI-225).
- **L8** (SSH certificates): OpenSSH checks a certificate only at login. A session opened within the window (and the
  channels of a multiplexed connection, `ControlMaster`) outlives the window and the certificate's end; nothing on
  the agent side can end it. A role should therefore set `force_command`, wrapped in `timeout` (`timeout 600
  /usr/bin/deploy`), and the server can bound sessions further (`ClientAliveInterval`, `ChannelTimeout`). Without
  `force_command` a shell is as powerful as the account of the principal at every server that trusts the CA for it.
  The broker cannot revoke a certificate (OI-222): in plain mode the agent process holds key and certificate until
  `valid before` (at most the role's ttl, one hour). With symbolon-proxy the agent process can still use the socket
  for any login to the role's hosts within the window: that is the grant.
- **L9** (TOTP codes): a released code is valid until its period ends (less than P + 10 seconds, one step of drift
  more at a verifier that allows it) and the agent process holds it in plain (AG-26). Within that time it can use the
  code more than once, for another action of the same account at the same service (a login instead of the confirmed
  transfer, another device enrolment), or hand it on; a verifier that refuses a code it has already accepted (RFC 6238
  §5.2 recommends it) stops only the second use. Host and window are advisory, as in plain mode (L1). The code is a
  second factor only: the agent needs the other credentials of the account as well, and every code needs its own
  approval. Keep TOTP secrets for agents that must log in, and prefer a service's API tokens (with a broker, AG-17)
  where there are any.
- **L3** (whoever holds the agent identity): the proxy's data directory is the agent's capability. A sandbox that
  can read it can ask in the agent's name and read approved values (as in plain mode). The confirmation code
  (AG-27) lets the human notice a request that no session they watch made, but it authenticates nothing: a holder
  of the identity can make a request whose code matches one it has seen (about 2^40 hash evaluations), and while the
  human expects no request at all, a matching code is not even needed to be approved by mistake. Revoke a leaked
  identity (AG-5).
- **L4** (human): a human who approves everything gives the agent everything the record allows. The record bounds it
  (secrets, hosts, window, expiry).
- **L5** (metadata): the server learns which machine asked, when, how often, and whether and when a device decided.
  The sizes of request, hint and decision reveal nothing more: all are padded to one size each (§3, AG-11, AG-29;
  OI-242). That a request has no hint tells the server that the agent never got a decision, which it knows.

## 8. Formal model M16

`formal/m16-agent-approval.pv`: one owner account (identity key), honest agents (keys secret, held by a proxy) and a
compromised agent (key published), records inserted only by the registration (fingerprint comparison scoped as in
M1), the server as the network attacker that also chooses every handle, host, purpose and window of the agents'
requests. `host` stands for the list of destinations of a request, one opaque value (that every one of them must be in
the record is tested in `core/agent`). Secret values are `val(h)` for handles `h` (private function).

| ID | Property | Result |
|---|---|---|
| Q1 | `ProxyAccept(a, h, host, w, r)` ⇒ `HumanApprove(a, h, host, w, r)`, injective: every accepted decision was approved for exactly that agent, handle, host, window and request, once | true |
| Q2 | `ProxyAccept(a, h, host, w, r)` ⇒ `Allowed(a, h, host)`: only allow-listed destinations | true |
| Q3 | `attacker(val(h))` ⇒ `HumanApprove(a, h, …)` ∧ `Compromised(a)`: a value reaches the attacker only through an approval to a compromised agent | true |
| Q4 | `HumanApprove(a, h, host, w, r)` ⇒ `AgentRequest(a, h, host, w, r)`: the human approves only requests the agent made | true |
| Q5 | `DeviceRelease(s, a, h, host, w, r)` ⇒ `HumanApproveIn(s, a, h, host, w, r)`: in a dialog `s` the device releases exactly what the human approved in `s`, although the server lists the request id again at the decision and a compromised agent can seal several requests under one id | true |
| Q6 | `ProxyRules(a, h, host, rl, r)` ⇒ `AllowedRules(a, h, host, rl)`: the allow rules the proxy enforces are the ones the human wrote into the record for that secret (rules are an opaque value; their matching, AG-16, is tested in `core/agent`) | true |
| S6 | sanity: the proxy takes the rules from its own unsigned input instead of the decision | false (attack: rules the human never wrote) |
| S1 | sanity: the decision names nothing of the request (ctx without request and request_hash); the proxy uses it for its pending request | false (attack: an approval for one host is used for another) |
| S2 | sanity: the device accepts a request from a bundle the server serves (no kid pin) | false (attack: value leaks) |
| S3 | sanity: the decision carries handle, host and window but not the request id (replay across requests) | false (attack: injectivity) |
| S4 | sanity: the agent accepts a decision signed by any key | false (attack: server-forged approval) |
| S5 | sanity: the device decides the request listed at the decision without comparing its hash with the one shown | false (attack: a swapped envelope under the same id is released) |
| R1 | reachability: the honest run completes | reached |

TOTP codes (AG-23…AG-26) leave M16 unchanged: the request, the envelopes, the contexts, the `request_hash` binding
and the checks on both sides are the same; the decision only carries another value (a code instead of a field value)
and a flag inside the signed, padded payload. M16 treats the released value as an opaque `val(h)` per handle, and
what the device puts there (a field value, or a code it computes from a key that is never sent) does not change who
can receive it (Q3) or for which request (Q1, Q5). That the key itself is never sent is a property of the device's
computation (AG-24), tested in Go (`core/agent`, `core/sync`, `TestRule_AG_TOTPKeyStaysOnDevice`); that a code can be
used more than once within its period is limit L9, outside the model like the window (AG-13).

The confirmation code (AG-27, PX-19) is outside M16 as well: it is a display aid for the human, computed from
`request_hash` on both sides, and no event of the model depends on it. Q1–Q6 hold whether or not the human compares
it; what it adds (telling concurrent sessions of one identity apart) is about the human's choice, which M16 leaves
to the attacker-chosen requests the human approves (Q4, Q5).

## 9. Formal model M18

`formal/m18-agent-broker.pv` adds the broker of AG-17…AG-19 (22 BR-39…BR-42) to M16's request and decision: the
device seals the grant to the pinned broker bundle under `ctx_grant` and puts it into the decision, the agent posts
it to the broker over the attacker's network, the broker opens it with its own id and the posted agent and request
ids, keeps one replay entry per request, mints a fresh token and seals it to the grant's agent bundle under
`ctx_token`, and the agent checks the answer's bundle against the grant's recipient kid. The attacker also registers
agent and broker machines with any bundle (a copy of an honest broker's included) and holds compromised agents'
keys; honest brokers and the account identity keep theirs. M16's request binding (`request_hash`, AG-10) is not
repeated.

| ID | Property | Result |
|---|---|---|
| A1 | `BrokerMint(b, a, r, role, tok)` ⇒ `HumanApproveBroker(a, r, role, b)`, injective: the honest broker mints only for a grant a human approved for exactly that agent, request, role and broker, one token per grant | true |
| A2 | `AgentUsesToken(a, r, tok)` ⇒ `BrokerMint(b, a, r, role, tok)` ∧ `HumanApproveBroker(a, r, role, b)` (or the human pinned an attacker's broker `b`): the agent uses only a token the approved broker minted for its own request | true |
| C1 | `attacker(tok)` ∧ `BrokerMint(b, a, r, role, tok)` ⇒ `Compromised(a)`: a token minted for an honest agent stays secret | true |
| R1 | reachability: an honest agent uses a token | reached |
| S1 | sanity: the broker keeps no replay entry | false (attack: one grant, two tokens) |
| S2 | sanity: the grant names no agent bundle, the broker seals the token to a bundle from the posted body | false (attack: the token leaks) |
| S3 | sanity: `ctx_token` without the request id | false (attack: the token of one request is used for another) |
| S4 | sanity: the agent does not compare the answer's bundle with the grant's recipient kid | false (attack: a token sealed by the attacker is used) |
| S5 | sanity: the broker takes the broker id from the grant's ctx instead of its own | false (attack: a grant addressed to another machine id with a copy of the broker's bundle is redeemed under the broker's role) |

`formal/m18b-agent-ssh.pv` (M18b) adds the SSH certificates of AG-20…AG-22 (22 BR-42 `ssh`): the agent side generates
a fresh SSH key per request and puts its public key into the request, the device approves (agent, request, key,
broker, role) and copies the key into the grant, the broker certifies the grant's key with its CA (role, fresh
serial) and seals the certificate as the token, the agent side checks that the certificate is for its own key and
then answers login challenges of any server (the attacker may ask it to sign anything), and `sshd` accepts a login
with a certificate of the honest CA and a signature of the certified key. Attacker as M18; the CA keys of honest
brokers stay secret. Validity times, options, extensions and the host-key restriction of PX-16 are not modelled
(the restriction is a local policy check of `core/sshagent`, tested in Go and against OpenSSH).

| ID | Property | Result |
|---|---|---|
| K1 | `BrokerCertifies(b, a, r, k, role)` ⇒ `HumanApproveSSH(a, r, k, b, role)`, injective: the honest broker certifies only the key of a request a human approved, for that agent, request, broker and role, once | true |
| K2 | `SSHLogin(k, role)` ⇒ `HumanApproveSSH(a, r, k, b, role)`: a login with a certificate of the honest CA uses a key some human approved for that role | true |
| K3 | `attacker(kp)` ∧ `SSHKeyOf(a, kp)` ⇒ `Compromised(a)`: the SSH private key of an honest agent stays secret | true |
| R2 | reachability: an honest agent holds a certificate of the honest CA for its own key | reached |
| R3 | reachability: `sshd` accepts a login with a certificate of the honest CA | reached |
| S6 | sanity: the broker certifies a key from the posted body instead of the grant's | false (attack: the attacker replaces the key in the honest agent's post and gets a certificate for its own key) |
