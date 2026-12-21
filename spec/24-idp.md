# 24 IdP policy and directory suggestions (phase 4, AP 4.4)

Draft 1. An org can require that its members, in addition to everything else, have logged in recently at the
organisation's own OpenID Connect identity provider (IdP) before they use the org's vaults: the policy "IdP required"
of konzept 5.4. The IdP **gates access, it never holds or releases keys**. This file also specifies directory
suggestions (konzept 7.5): a directory (SCIM, LDAP) may only *suggest* membership changes that an admin then signs.
Rules carry the prefixes `IP-` (IdP policy) and `DS-` (directory suggestions).

There is still no OIDC for identity (konzept 5.4, docs/entscheidungen.md): accounts are created with an invite, devices
join by pairing, passkeys or recovery codes, and recovery stays with recovery codes and emergency access. Nothing in
this file changes how a key is created, wrapped, delivered or recovered, and no formal model is added: an IdP login is
an input to access-control decisions only (IP-1). Its output never reaches a key derivation, a signature acceptance or
a log validation rule, so the models M1–M14 are unaffected.

## 1. Trust boundary

- IP-1 (what the IdP gets and gives): during a login the IdP receives the client id, a redirect URI (loopback, or
  the Android app's claimed one, IP-8b), the
  scope, a random `state`, a PKCE challenge and the `nonce` of IP-6 (a hash of a short-lived session public key,
  not linkable to the account by the IdP). It returns an ID token. The ID token and everything derived from it are
  used **only** to decide whether a session may use the org's vaults: never as key material, never to create an
  account, a device, a pairing or a recovery, never to admit a member or to approve a quorum entry. Losing access to
  the IdP never makes data unrecoverable and gaining it never decrypts anything.
- IP-2 (what a hostile or failing IdP can do): a malicious IdP (or its administrator) can mint logins for anyone,
  which removes only this extra gate (back to an org without the policy: devices, keys, roles and the server's other
  checks still decide), and it can refuse logins, which blocks the org's vaults on honest clients and the honest
  server after at most `max_age` (a denial of service the org accepted with the policy). It learns when members log in.
  It cannot read or change items, membership, policies or keys. An IdP that is gone for good is handled in IP-15
  (operator) and IP-18 (quorum).
- IP-3 (what the Symbolon server can do): server enforcement (IP-14) is access control, like every server check
  (02 §13, 05 §17): a **malicious server ignores it** and gains nothing new, because it holds only ciphertext.
  Against a malicious server the policy protects nothing beyond the honest-client check (IP-17), which binds honest
  clients only (PO-8). The server check is a defence of an honest server against **stolen sessions and stolen
  devices** (a thief without the member's IdP login loses access after `max_age`) and a fast cut-off for
  **offboarding** (disabled at the IdP → no new access after `max_age`). It does not replace `org offboard`: what a
  member already decrypted stays with it, and only revocation with rotation protects new secrets (G7, 13 OB-1, IP-19).

## 2. The policy key `idp`

```
idp = { issuer: text, client_id: text, max_age: uint, group: text }     # value of the policy key "idp" (13 PO-2)
```

- IP-4 (schema, 13 PO-3): all four members are present, no other member. `issuer` is an `https` URL of at most
  255 bytes with a host, without user info, query or fragment (an optional port and path are kept); it is compared
  byte for byte with the `iss` claim and is the base of discovery (IP-5). `client_id` is 1 to 255 printable ASCII
  bytes (0x21–0x7e); it must equal the `aud` claim. `max_age` is the lifetime of a login in seconds, 3600 to 604800
  (1 hour to 7 days; 43200 = 12 hours is the recommended value). `group` is empty (no group check) or 1 to 255 bytes
  of text without control characters; then the ID token's `groups` claim must contain it (IP-10). A value outside
  this schema makes the `set-policy` invalid (`logs.ErrMalformed`). Absent key: no IdP requirement.
- IP-4a (fail closed): `idp` is security relevant and never listed in `optional` (13 PO-4). A client that does not
  know it (policy level below 3, 13 PO-5) treats the policy as unsupported and refuses the org's vaults
  (`logs.ErrUnsupportedPolicy`). `idp` is a quorum change like every policy (13 §1, QR-8): neither the server nor a
  single admin can add, weaken or drop it.

## 3. Login of a native client (RFC 8252)

- IP-5 (discovery): the client fetches `<issuer without a trailing "/">/.well-known/openid-configuration` over HTTPS
  (certificate and host verified, no redirects, at most 64 KiB, 10 s). The document is strict JSON (no duplicate
  member names, also under the case folding of Go's `encoding/json`, where `ſ` equals `s` and `ı` equals `i`; depth
  at most 16); unknown members are ignored. Its `issuer` must equal the
  pinned issuer byte for byte; `authorization_endpoint`, `token_endpoint` and `jwks_uri` must be `https` URLs without
  user info or fragment; `code_challenge_methods_supported` must contain `S256` (an IdP without PKCE is refused).
- IP-6 (authorization request): authorization code flow with PKCE (RFC 7636, `S256`) and a loopback redirect
  (RFC 8252 §7.3): the client listens on `127.0.0.1` on an ephemeral port and uses
  `redirect_uri = http://127.0.0.1:<port>/callback`. Parameters: `response_type=code`, `client_id`, `redirect_uri`,
  `scope` (`openid`, plus `groups` when the policy names a group; the user can add scopes), `state` (32 random
  bytes), `code_challenge = base64url(SHA-256(code_verifier))` with a `code_verifier` of 32 random bytes in
  base64url, `code_challenge_method=S256` and

  ```
  nonce = base64url(H(LABEL("idp-nonce") ‖ session_key))     # session_key: the 32-byte public session key (05 SV-1)
  ```

  of the server session in which the token will be presented (base64url without padding throughout). The URL is
  opened in the system browser, never in an embedded web view (RFC 8252 §8.12). The listener accepts exactly one
  request to `/callback`; any other path is answered 404 and does not end the flow. A callback whose `state` differs
  (constant-time comparison) or that carries `error` ends the login; the listener closes after the callback or after
  5 minutes, and the page it returns is static text without external resources.
- IP-7 (token request): `POST token_endpoint` with `grant_type=authorization_code`, `code`, `redirect_uri`,
  `client_id` and `code_verifier` (a public client: no client secret), no redirects, response at most 64 KiB, strict
  JSON object with a string `id_token`. Access and refresh tokens in the response are discarded and never stored.
- IP-8 (client check): the client fetches `jwks_uri` (as IP-5, at most 64 KiB) and verifies the ID token with IP-10
  on its own clock before it sends it anywhere. Then it presents it (IP-9). Only after the server accepted it does the
  client record the login (IP-17).
- IP-8a (other platforms): the desktop app runs the flow of IP-5…IP-8 with `internal/idpflow` (bindings
  `ListIdPOrgs`, `IdPLogin(org)`, `CancelIdPLogin`, `ui/src/backend/idp-types.ts`): the authorization URL opens in the
  system browser (`xdg-open` through the Wails runtime, never the app's web view), the loopback listener and the
  token check are those of the CLI, the wait runs outside the app's lock and one login at a time, and a lock during
  the wait cancels it and discards the token. After its own check the app presents the token in its current server
  session (IP-9), sets the server's mirror when the account is an owner or admin of the org (IP-15), records the login
  (IP-17), syncs and links the org vaults it administers. Without a recorded login, with a local session (07 CS-18)
  or with anything missing it refuses as before. The web view never sees the URL, the code or the token.
- IP-8b (Android, OI-250): the same flow with a claimed `https` redirect (RFC 8252 §7.2) instead of the loopback
  listener, which another app on the phone could bind. `redirect_uri = https://<link host>/idp-callback`; the link
  host is fixed by the app build (the official build: `symbolon.space`; an own build: its RP-ID host, 02 RI-6) and
  its `assetlinks.json` names the app with `delegate_permission/common.handle_all_urls`, which Android verifies
  (`autoVerify`). The org's IdP client must allow this redirect URI next to the loopback one. The redirect URI is
  an `https` URL of at most 255 bytes with a host and a path other than `/`, without user info, query or fragment
  (`oidc.CheckRedirect`). The authorization URL opens in a Custom Tab or the default browser, never in a web view.
  Android hands the redirect to the app as an intent; any app can send it such an intent, so the core checks the
  callback (`oidc.ParseCallback`): at most 8 KiB of printable ASCII, exactly the redirect URI followed by `?` and a
  query, no fragment, a query that parses strictly, `state` exactly once and equal to the waiting login's
  (constant time) — checked first, so that a callback without the state can neither end nor complete the login and
  leaves it waiting —, then `error` ends the login and otherwise `code` exactly once and not empty. One login waits
  at a time: a new start replaces it, and it ends after 5 minutes, with a lock and with a cancel; a callback is
  taken once. Token request, check (IP-8, IP-10), presentation (IP-9), mirror (IP-15), record (IP-17), sync and the
  links of the org vaults are those of IP-8a, the network steps outside the app's lock. If Android does not hand the
  redirect to the app (an unverified association), the browser opens the link host, which serves no page (RI-6):
  the login fails closed; the code that reached the host is useless without the PKCE verifier, which never leaves
  the app, and the token's nonce binds the app's server session (IP-6). Every error path leaves the org's vaults
  refused (IP-17).

## 4. Assertion at the server

- IP-9 (presenting): `PresentIdPAssertion(org, id_token)` is accepted only from a session created by a device
  authority (05 SV-2; not a machine session, not a WebAuthn session, whose sessions therefore cannot pass the gate)
  of an account that is an admitted member of the org in the server's mirror (role other than `invited`, 05 SH-1),
  for an org that has an IdP mirror (IP-15) whose issuer the operator configured (IP-13).
- IP-10 (verification, shared by server and client, `core/oidc`): the token is a compact JWS of at most 8 KiB whose
  segments are strict unpadded base64url and decode to at most 1 KiB (header), 6 KiB (payload) and 1024 bytes
  (signature); the header has only the members `alg`, `kid`, `typ` (and `x5t`, ignored);
  `alg` is `RS256` or `ES256` (no `none`, no HMAC, no RSA-PSS; the key decides the algorithm, so a public key can
  never serve as an HMAC secret); `kid` is a string of 1 to 256 bytes that names a key of the issuer's JWK set (keys
  as 22 BR-20: RSA 2048–8192 bits with exponent 65537, P-256 on the curve, no members of a private key;
  `core/crypto/jose.go`). The shape, the
  header, the JWK set, the audience and the time rules up to `iat` before `exp` and `nbf` are one parser
  (`oidc.ParseJWS`, `oidc.ParseKeySet`, `oidc.Audience`, `oidc.Times`) that the broker's verifier uses too (22 §4,
  OI-254). The payload is strict JSON with:
  `iss` = the policy's issuer (exact); `aud` = the policy's `client_id`, as a string or as an array of exactly that
  one element; `azp` absent or the `client_id`; `exp` after now − 60 s; `iat` at most now + 60 s and at least
  now − 600 s (a login that just happened); `iat` before `exp`; `nbf` absent or at most now + 60 s; `nonce` exactly
  the value of IP-6 for the presenting session; `sub` a non-empty string of at most 255 bytes; with a policy group,
  `groups` an array of at most 256 strings that contains the group exactly. Integers are non-negative JSON integers
  of at most 16 digits. Any failure refuses the assertion with a fixed reason, never with token content.
- IP-11 (record): the server stores per (account, device authority, org) only
  `valid_until = min(iat, now) + max_age` — not the token, not its claims. It records a login only under the mirror
  the token was verified against: verification (IP-10) and record are two steps, so the record names the issuer,
  client id, `max_age` and group it was verified for, the database locks the mirror's row while it writes the record
  and refuses it (`NotFound`) if any of the four differ; a mirror change running at the same time (IP-15) either
  waits for the record and then ends it with every other login, or the record waits for it and is refused
  (migration 00027). A token without the group, presented while an owner adds the group, is therefore never
  recorded under the mirror that requires it (IP-19). Every later session of the **same device
  authority** uses the record until `valid_until` (the CLI signs in for every command); the record dies with the
  authority (revocation ends its sessions anyway) and with any change of the org's mirror. A token is bound to the
  session it names by `nonce`: replayed in another session (or by another device) it fails IP-10.
- IP-12 (subject binding): the first accepted assertion of an account for an org binds
  `subject = H(LABEL("idp-subject") ‖ len16(issuer) ‖ issuer ‖ sub)`; a later assertion with another subject is
  refused, so that a thief who holds a member's device and an IdP login of its own (another IdP user in the same
  group) does not pass. An owner or admin of the org resets the binding of a member (`ResetIdPSubject`, e.g. after the
  IdP account was re-created); it also ends when the account leaves the org mirror and with any change of the
  mirror's issuer.
- IP-13 (issuers at the server): the server never fetches anything from the network (egress deny, docs/betrieb.md).
  The operator lists the issuers it accepts and their JWK sets in a file (`SYMBOLON_IDP_ISSUERS`: at most 8 issuers,
  each `{issuer, jwks}` with the issuer's JWK set inline or as a path), read at start. Refreshing the key sets after
  a key rotation of the IdP is the operator's job (a timer outside the server's network namespace, then a restart);
  an unknown `kid` is refused (`FailedPrecondition`) and named in the server log. `SetOrgIdP` refuses an issuer the
  operator did not configure.
- IP-14 (the gate): for an org with a mirror, a session of an account whose (account, authority) holds no unexpired
  record for that org is treated as if the account had **no role** in the org and in every vault linked to the org
  (IP-15): no org-log appends, no relay (13 QR-2), no invitations or mirror changes, and no reads or writes of a
  linked vault's log, heads, blobs, envelopes (the member's own TK envelopes included, metadata as well as payload,
  migration 00026), attachments, audit records or access requests. Where the server asks whether two accounts share
  an org, the caller's side goes through the gate too (migration 00027): a gated member files no access request
  through the gated org, adds no account it shares only the gated org with to a vault (05 SH-2), and as a requester
  neither files, lists nor withdraws access requests for a vault linked to the gated org, even through another org
  it shares with an admin of the vault (it is no vault member, so the vault's own gate never applies to it). The
  other account's side is the mirror role (the gate is per session, and the other account has none here).
  Org-log **reads** are not gated: the signed policy names the issuer a member logs in at, and membership is no
  secret among members. The server applies it in the role functions every row-level policy uses (migration
  00025), so a new RPC cannot forget it; a definer function that reads `app.org_members` itself must ask
  `app.org_role` for the caller (00027). Exempt are
  `GetOrgIdP` and `PresentIdPAssertion` (needed to log in), `GetOrgLog`, the **account logs** of co-members
  (`app.may_read_account`: public keys and authorities, which a member needs to validate the ungated org log and
  which reveal no vault content; the same accounts are readable as org co-members anyway), the lists of the caller's
  own orgs and vaults (ids only), the server export of the account's own records (05 EX-1: memberships, logins,
  its own access requests without payload), an invited account (it reads only the genesis and cannot log in before
  it is admitted) and machine sessions: a machine (05 §10) is a principal of its own with no human and no IdP account; its access
  is its grant, which the vault's admins revoke (13 OB-1).
- IP-15 (the server mirror, 05 SH-1): the server cannot verify the signed policy, so clients mirror it like roles.
  `SetOrgIdP(org, issuer, client_id, max_age, group, policy_seq)` and `ClearOrgIdP(org)` by an owner or admin of the
  org (mirror role; gated by IP-14, so once a mirror exists only with a valid record: a stolen admin session cannot
  remove or redirect the gate); `policy_seq` is the position of the `set-policy` (a hint the server cannot verify);
  the server refuses a `policy_seq` below the mirror's (`FailedPrecondition`, migration 00026), so a stale client
  cannot take the mirror back to an older policy; the same position is accepted (a repair). Clients set it after the
  `set-policy` that adds, changes or removes `idp` was appended (the client that appends it), and whenever an owner
  or admin finds the mirror different from the validated policy after an IdP login (self-healing). `LinkVaultOrg(vault,
  org)` records that an org-owned vault (03 VL-1) belongs to the org: by a vault admin (mirror role `admin`) who is an
  admitted org member, once; a link is never moved or removed while the vault exists. Clients link every org vault
  they administer before they set the mirror, after every IdP login (also a vault admin that is no owner or admin
  of the org) and when they create a vault of an org with `idp`; a vault none of whose admins ran a current client
  is not gated at the server yet (`org idp status` shows it, IP-20). The operator can drop a mirror
  (`symbolon-admin idp-clear <org id>`), the escape when the IdP is gone for good.
- IP-16 (what the server learns): that an org uses an IdP, its issuer, client id, `max_age` and group name; which
  vaults belong to such an org; per device authority until when its last login counts; a hash of each member's IdP
  subject. Not the token, its claims, names or addresses.

## 5. Honest clients

- IP-17 (client check): an honest client loads the keys of an org vault (13 PO-6, `sync.Engine.LoadVaultKeys`,
  `VaultPolicy`) under a policy with `idp` only if its client state (07 §2 `idp`) holds a login for the org with the
  policy's issuer and client id whose time `at` (its own clock at recording) satisfies
  `at ≤ now < at + max_age`; otherwise `sync.ErrIdPLogin` ("run `symbolon org idp login <org>`"). The login is
  recorded after the client's own check (IP-8) once the server accepted it, or when the server has no mirror yet (it
  does not enforce the policy; the client says so and an owner or admin sets the mirror). A policy change of
  issuer or client id makes the old login useless. The client records the subject hash of IP-12 too and warns when a
  later login has another subject.
- IP-18 (what stays usable): the check gates the **vaults** of the org only. The org log (members, policy, proposals
  and approvals) stays usable on honest clients, so that a quorum can always drop or change the policy; at the
  server those operations need a valid record (IP-14) or the operator's `idp-clear` (IP-15). The personal vault, the
  family and other orgs are never affected (konzept 5.4). A device paired into such an account holds no login yet: the handover (07 HO-1) and the
  gossip comparison skip the heads of the org's vaults instead of failing, and load none of their keys; the device
  reads them after its own `org idp login`.
- IP-19 (offboarding): disabling a member at the IdP, or removing it from the policy's group, ends its use of the
  org's vaults on honest clients and the honest server within `max_age`. Owners and admins see, in `org idp status`,
  the members whose last login ran out (a server hint, per member the latest `valid_until`), with the hint to run
  `symbolon org offboard <org> <member>` (13 OB-1): revocation and rotation remain necessary, because the member
  keeps what it decrypted and, with a modified client or a malicious server, the keys it already held.
- IP-20 (known gaps of the server gate, defence in depth only; honest clients enforce IP-17 regardless):
  (a) the server cannot tell which vaults belong to an org (the vault log is the client's to validate), so a vault
  is gated only once one of its admins linked it (IP-15); until then a gated member keeps the server-side access to
  it (`org idp status` counts the unlinked vaults this device knows). (b) Account logs of co-members stay readable
  (IP-14 exemption). (c) The mirror's values and `policy_seq` are what an owner or admin with a valid login says: such
  an admin can set other values at the current position or clear the mirror (IP-3); only the monotonic
  `policy_seq` (IP-15) is checked, and a mirror cleared and set again starts without one. (d) Everything a member
  decrypted before its login ran out stays with it (IP-19).

## 6. Directory suggestions (LLDAP, SCIM)

- DS-1 (suggestions only, konzept 7.5): a directory never changes membership. An owner's or admin's client may read a
  group from a directory and compare it with the validated org log; the result is a list of **suggestions**:
  directory users without org membership (invite them, `org invite`, or admit them after they redeemed, `org admit`
  with the safety-number comparison of 05 SH-3) and org members missing from the directory (offboard them, 13 OB-1).
  Nothing is applied automatically; every change is the usual signed entry (`add-member` by one admin, quorum where
  13 §1 requires it), after the usual checks (pins, safety numbers). A malicious directory can only suggest wrong
  changes, which the admin sees and refuses.
- DS-2 (matching): a directory user matches an org member by the Symbolon handle (`userName` = handle, compared
  exactly after lower-casing ASCII); the handle comes from the server (a hint) and only names whom to look at; the
  safety number decides (PN-1).
- DS-3 (SCIM 2.0 read client, RFC 7643/7644): `GET <base>/Groups?filter=displayName eq "<group>"` and
  `GET <base>/Users/<id>` for each member, over HTTPS only, no redirects, a bearer token from the environment
  (`SYMBOLON_SCIM_TOKEN`, never on the command line or in a file of Symbolon), each response at most 1 MiB, at most
  1000 members, strict JSON (as IP-5, unknown members ignored). Only `id`, `displayName`, `members[].value`,
  `userName` and `active` are read; inactive users count as missing.
- DS-4 (LDAP and other sources): there is no LDAP client (it would need a BER/LDAP dependency, OI-251). LLDAP and
  other directories are used through a plain list of user names, one per line (`--file`), for example produced by
  `ldapsearch` or LLDAP's GraphQL API; the list is treated as in DS-1.

## 7. Attack rows (06)

| Attack | Expected |
|---|---|
| A session or device whose login ran out (`valid_until` passed) reads an org vault or the org log | server: no role (`PermissionDenied`/`NotFound`); honest client: `sync.ErrIdPLogin` before loading keys |
| Token of another issuer, another audience, an `azp` of another client, `alg: none`, `HS256` with the RSA key as secret, an unknown `kid`, an expired token, a token issued 20 minutes ago, a missing group | refused (IP-10), no record |
| A captured token presented in another session or by another device (`nonce` of another session key) | refused (IP-10) |
| A thief with a member's device logs in with its own IdP account | refused (IP-12, subject binding) |
| A stolen admin session without a login clears or redirects the server mirror | refused (IP-14, IP-15) |
| A stale client sets the server mirror to an older policy position | refused, `FailedPrecondition` (IP-15, migration 00026) |
| A member whose login ran out reads its own TK envelopes of a linked vault | refused, metadata included (IP-14, migration 00026) |
| A member whose login ran out files, lists or withdraws access requests for a linked vault, or adds a co-member of the org to a vault of its own | refused (IP-14, migration 00027) |
| A member removed from the group presents a token while an owner adds the group to the mirror | not recorded under the new mirror (`NotFound`; IP-11, migration 00027) |
| The server (or one admin) appends a `set-policy` without `idp` without quorum, or replays an older one | `logs.ErrMalformed` / `logs.ErrUnauthorised` (QR-8); the client keeps requiring the login |
| The server drops its mirror or never enforces it | no effect on honest clients (IP-17); documented limit IP-3 |
| An older client meets a policy with `idp` | `logs.ErrUnsupportedPolicy` (IP-4a) |
| A directory suggests adding an attacker | only a suggestion; admission needs the admin's signed entry after the safety-number check (DS-1) |

## 8. Implementation

`core/oidc` (strict package, no I/O): strict JSON, JWK sets, ID-token verification (IP-10), nonce and subject (IP-6,
IP-12), discovery and token responses (IP-5, IP-7), PKCE and the authorization URL. `core/logs`: the policy key
(IP-4, policy level 3). `core/sync`: the client state record and the check (IP-17). `server/`: migrations 00025
(mirror, links, records, subjects, gated role functions; RLS and FORCE), 00026 (monotonic `policy_seq`, gated TK
envelope reads) and 00027 (the record bound to the verified mirror, the gate where definer functions ask for a
shared org, gated access requests), `IdPService`, the issuer file (IP-13),
`symbolon-admin idp-clear`. `internal/idpflow`: the loopback flow (IP-5…IP-8) and the flow with a claimed redirect
(`Begin`, `Code`, `Finish`, IP-8b); `core/oidc` checks the redirect URI and the callback. `internal/directory`: the SCIM client
and the list source (DS-3, DS-4). CLI: `symbolon org idp login|status|reset`, `symbolon org directory`, the policy
key in `org propose <org> policy idp=…`.
