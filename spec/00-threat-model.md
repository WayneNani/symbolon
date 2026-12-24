# 00 Threat model

Draft 1.

## Parties

- **User**: a person with an account. The account is controlled by its **authorities** (02 §3): devices
  (hardware-protected device KEK), PRF passkeys and recovery codes. Passkeys without PRF only authenticate to the
  server.
- **Organisation**: family or team. Has owners, admins and members; groups are member lists without keys.
- **Machine**: a non-human principal (server, CI job via broker, AI agent) with its own key bundle and read access to
  secrets vaults.
- **Server**: API server plus Postgres. Stores ciphertext and metadata, relays messages.
- **`symbolon-share`** (optional): static recipient pages for share links (phase 2) and request links (phase 3).
- **Push service** (optional, phase 3): a UnifiedPush server such as ntfy, or an APNs relay, that forwards
  content-free pings from the server to devices that opted in (17). Treated like the server: it may drop, delay,
  replay or observe pings, and learns their timing.
- **Icon service** (optional, phase 3): `symbolon-icons` fetches website icons for the host names that devices which
  opted in send it, without accounts or keys (19). It is not on any path of the Symbolon protocols; it learns those
  host names and the devices' addresses and may answer anything, so clients re-validate its images.
- **`symbolon-eso`** (optional, phase 4): a machine (05 §10) inside a Kubernetes cluster that hands single values
  to the External Secrets Operator (21). Everyone who can read the cluster's Secrets can read what it serves; the
  server learns nothing new and cannot inject values (21 §1.1).
- **Broker** (optional, phase 4): `symbolon-broker`, a separate trust domain on a host of its own: a machine
  (05 §10) that exchanges OIDC ID tokens of CI jobs for short-lived credentials (22). It holds the plaintext of its
  vaults, an SSH CA key and Postgres admin credentials; whoever controls its host can issue everything those allow
  (22 §1.1). The server learns nothing new and can neither read nor widen its policy.
- **IdP** (optional, phase 4): the OpenID Connect identity provider of an org whose policy requires a login there
  (24). It gates access to the org's vaults and never holds or releases keys; a hostile IdP can remove only that
  extra gate or block access (24 IP-2).

## Adversary

The primary adversary **fully controls the server**: storage, code, TLS endpoint and every response. It can:

1. read and modify all stored data, including history,
2. answer clients arbitrarily and differently per client (forking),
3. withhold, reorder, replay, roll back or delete data,
4. substitute public keys, envelopes, wraps, salts, parameters and log entries,
5. create accounts, organisations, invitations and its own key bundles,
6. collude with one or more **malicious members** of an organisation (who hold the keys their role grants),
7. collude with a **removed member** or a **removed authority** (a stolen device, a used or stolen recovery code),
   which kept every key it ever held,
8. observe and modify network traffic (TLS is not part of the security argument),
9. serve the recipient pages of `symbolon-share`.

The adversary does **not** control: honest clients' code and platform key stores, the user's passkey authenticators,
the WebAuthn platform, printed recovery codes, pairing and confirmation codes shown on the user's own screens, the
out-of-band channel used for safety-number and fingerprint comparison, the release signing keys of honest client
builds (offline hardware key plus cosign, from phase 1), and the DNS and hosting of the account's RP ID domain:
`symbolon.space` by default, or a deployment's own RP ID, whose domain then belongs to its operator (02 §13; known
limits).

## Assets

Item plaintext (including titles, URLs, notes, attachments), account key `AK`, authority and identity private keys,
vault keys `TK`, item keys `IK`, recovery codes, membership and role state, client state (07), and the integrity of
all of these.

## Security goals

| ID | Goal |
|---|---|
| G1 | **Confidentiality.** The adversary learns no item plaintext and no key material of honest users, except what is granted to malicious members it colludes with. |
| G2 | **Item integrity.** An honest client accepts an item revision only if it was signed by a principal holding write rights in that vault at the vault-log position the revision references, and only through a head chain that extends the client's last accepted head and holds every head that a usable entry of the client's vault log names (04 HD-2, HD-11). Fields and items cannot be swapped, truncated or moved between vaults. |
| G3 | **Membership authenticity.** An honest client accepts a key-granting operation (AK to an authority, TK to a principal) only if it was authorised by the relevant log and the envelope names that log entry or is named by it. |
| G4 | **Key authenticity.** Public keys used for encryption to other principals are bound to identities verified out of band (safety number, fingerprint), via a configured CA, or via trust-on-first-use with change detection. Identity changes are authenticated by the peer's account log from its pinned genesis and surfaced to the user. |
| G5 | **No downgrade.** The adversary cannot make an honest client use a format, algorithm or key hierarchy older than the client's minimum or the account's recorded minimum. |
| G6 | **Freshness.** A client that has seen state S detects any later presentation of a state older than S (rollback), any fork that conflicts with S, and any omission of items in a vault it has seen (selective deletion). |
| G7 | **Revocation.** After an admin rotates a vault epoch, a removed principal cannot decrypt items created or modified after the rotation, provided the writers have seen the rotation (HD-9). After an account rotation, a removed authority obtains no later AK and cannot sign entries accepted by clients that have seen the rotation. |
| G8 | **Recovery without escrow.** No party other than the user's own authorities (devices, PRF passkeys, recovery codes) can obtain `AK`. There are no recovery delegates and no org recovery (review H3). |
| G9 | **Transparency of trust changes.** Every addition or removal of an authority or login-only credential, every rotation, every admin and policy change is recorded in a signed log and shown to affected users. |
| G10 | **Metadata minimisation.** The server learns only: principal and object identifiers, memberships and roles, revisions, timestamps, padded sizes, access times. Authority and credential names are encrypted under AK. |

## Known limits (stated, not solved)

- **Fresh clients and removed authorities (formal finding F1).** A device that joins without pairing (PRF passkey,
  security key, recovery code) learns the account log from the server. A removed authority colluding with the server
  can show it a forked or rolled-back log in which that authority is still active and give it an attacker-chosen AK;
  everything such a device would write would be readable by the attacker. Mitigation: the device stays read-only
  ("unconfirmed") until a device the user holds confirms its head (05 §3.1, 07 §4). **Residual limit:** after a full
  loss (no other device of the account exists), confirmation is the user's explicit acceptance of the presented
  authority history (CF-5); a well-crafted fork that the user does not recognise as such is accepted. The same applies
  to an existing device that missed a rotation before the removed secret leaked, until it sees gossip or a newer head.
  Optional `largeBlob` heads (CF-6) and witnesses (20 TL-10, phase 4) narrow this further: with fresh witness
  co-signatures a fork or rollback of the own log behind what the witnesses saw is detected.
- **Fork resolution on a device that missed a removal (formal finding F3).** A resolution must carry the removals
  of every abandoned branch over (03 FR-5, 05 §5 step 4). If the server withholds the abandoned branch's removal from
  the resolving device as well, that device's rotation seals the new AK to the removed authority: it is then a device
  that missed a rotation (the F1/G7 class above). Clients on the abandoned branch refuse such a resolution and stay
  stopped; the user must resolve from a device on the branch that holds the removal (availability only).
- **Forking across users:** different users can be shown different consistent histories of a shared vault. Own
  devices cross-check from phase 1 (07 §7). For account logs (identity keys) the transparency log of 20 detects a
  split view when a client requires witnesses (TL-8c) or when the owner sees the other branch in the tree (TL-4);
  without witnesses a server that keeps a separate tree per client and never shows it to the owner is not detected
  (20 TL-8, model M14 S1), and `k` colluding witnesses defeat it (M14 L1). Org and vault logs are not logged (OI-16).
  With the C2SP checkpoints of 20 §9 (specified, not implemented; OI-303) witnesses secure consistency only within
  one origin, which the client computes from its server URL and a tree generation. A user who confirms a forged
  announcement of a new generation can be kept on a tree of their own under the new origin; entries logged after the
  change are not compared with the other users' tree (20 §9.8, CL-1).
- **Stale peer views (AN-3, HD-9):** a client that has not seen a peer's identity rotation, or a writer that has not
  seen a vault rotation, can be kept in that state by the server; G7 is conditional on having seen the rotation.
- **End of a right to write (04 HD-9 to HD-12; model M20 L1, L2):** a client that holds a removal, a rotation, a demotion
  to read, a release or a fork resolution that names a head accepts up to that head the same chain as every other client
  that holds the entry, no other head for an earlier position, and no chain that ends before it, also against the server
  together with the keys of the removed account. What stays:
  - A client that is not shown the entry accepts heads of the removed account as before. If it is shown the entry later, the
    vault's heads stop there. The cross-check finds the difference between devices of one account (07 §7), not between
    accounts. A device or member without a history of the vault has no mark of its own: a server that serves it a log that
    ends before the entry is not detected until it sees the entry or a gossip record.
  - What the removed account signed before the admin signed the entry is valid; the admin's client names the last head it
    is served.
  - A malicious admin, together with the server, can name a chain that others do not have. A server alone can show an
    honest admin a chain that ends early (not before the admin's own accepted head), or, to that admin only, one that
    does not validate; in the second case the entry names its end only after the user confirmed it (HD-12). Members
    that hold the other chain then stop. They see it, but there is no repair except a new vault (OI-335).
  - An entry without `head`, from a client before entry version 3, binds nothing. Until an entry that names a head follows it,
    only the closing head (HD-10) protects.
  - M20 proves the first sentence for logs and chains of bounded shape. That honest clients and an honest server never
    split is tested (simulation, spec/harness.md; the races of 04 SY-10 against PostgreSQL), not proved.
- **Stolen recovery code:** a recovery code is a full authority. Its thief can add a device and remove all others;
  the owner's devices are notified (G9) but cannot undo it. Codes must be stored like a house key.
- **RP ID domain operator (02 §13):** whoever controls the account's RP ID domain could host a page that asks the
  user's authenticator for PRF outputs (and thus the passkey authority and the vault keys) if the user approves the
  passkey prompt there. With the default `symbolon.space` that domain serves no HTML at all, its DNS uses DNSSEC and
  CAA, and it is an owner-controlled asset: the server operator does not control it (review H5). An account with a
  **per-deployment RP ID** under the operator's domain gives this power to the operator: it is outside the
  malicious-server model and acceptable only when operator and user are the same (a private deployment) or the
  operator is trusted with DNS and hosting of that domain. Mitigations (RI-6): a dedicated subdomain that serves only
  the association files and no HTML, never the bare registrable domain (pages of other subdomains could claim it),
  DNSSEC and CAA. The server still cannot change an account's RP ID (RI-2): a server that advertises another one is
  refused.
- **Compromised endpoint:** malware on an unlocked device reads what that device can decrypt; a local attacker can
  roll back local state files (CS-5).
- **Synced passkeys:** the platform account (iCloud, Google) that syncs a PRF-capable passkey can unlock the vault
  (decision 2026-11-22). Mitigated by G9 and head confirmation (a new device from a synced passkey is unconfirmed).
- **Revocation of past knowledge:** G7 covers future data only; previously decrypted secrets must be rotated.
- **External links:** share-link expiry and view counts are server-enforced only; the recipient page is served by the
  server and could exfiltrate the link key of that one share; request-link submissions are unauthenticated (RL-3) and use X25519 on the page, not X-Wing (18 §2, RL-20).
- **Server-side privacy functions:** account deletion, the server export and the audit per fetch are enforced and
  asserted by the server only (05 §15 AD-9, AU-6). A malicious server keeps what it was asked to delete, forges
  exports and audit records, or deletes an account unasked; it gains no key material and no client accepts anything
  because of them (a withheld signer log fails closed).
- **Emergency access (12 §9 E3, E9; model M9 L1):** the waiting period is enforced by the trustees' own clocks, but
  a veto travels through the server like every message: a server that withholds the owner's veto (or the request
  from the owner) from trustees who never saw it gets an honest trustee's release once the trustee approves. The
  defences are the trustee's out-of-band check before approving (EA-17), the threshold, and the rotation of the
  veto, which bounds the loss to data up to the veto. `k` colluding trustees can always combine their shares.
- **Temporary grants and break-glass (15 TG-7, BG-10; model M11 L1):** expiry binds honest clients; an expired
  grantee keeps the keys it held until a vault admin's client revokes and rotates, and a malicious one keeps what it
  read (G7). A break-glass release needs one vault admin's client to run; a veto the server withholds from that
  client is detected only afterwards as a fork of the vault log, when the responder may already have read the vault.
- **Push timing (17 §7):** a push service learns when a subscribed device's account had activity (one ping per
  coalescing window). Pings carry nothing and only trigger a normal sync; suppressed pings delay updates.
- **Availability:** the adversary can always deny service, including withholding envelopes and gossip.
