# Formal models

Tool: **ProVerif** (symbolic Dolev-Yao model; automatic proofs of secrecy and authentication for an unbounded
number of sessions). **Tamarin** remains the fallback for parts that need unbounded mutable state; M3 and M5 were
done in ProVerif with bounded log shapes (see each model).

The adversary in every model is the **server**: it controls the network channel and every stored object (bundles,
envelopes, log entries, heads) and can create its own principals and keys (00 "Adversary" 1–8). Where the threat
model lets the server collude with malicious or removed members, the model gives the attacker exactly those keys.

## Running

```
cd spec/formal
./run.sh                                   # needs `proverif` on PATH (CI)
PROVERIF="distrobox-host-exec podman run --rm -v $PWD:/work:Z localhost/symbolon-proverif:latest" ./run.sh
```

`run.sh` runs every `*.pv`, collects the `RESULT` lines and compares them with the `(* EXPECT: <substring> => true|false *)`
comment above each query. It fails on any "cannot be proved", on any expected result not met and on any attack not
marked as expected. Queries marked `=> false` are **sanity checks** (the attack must be found once the mitigation is
removed), **reachability checks** (`not event(...) is false`: the honest run completes, so the properties are not
vacuous), **documented limits** or **findings on the current spec text** (F3, with the proposed fix proved next to
it). ProVerif 2.05; the suite runs in about 13 min (M6, M7 and M8 a few seconds each, M10 under 10 s, M12 under 1 s, M13 ≈ 1 s, M16 < 1 s) (M3b ≈ 6 min, M4 ≈ 2 min, M9 ≈ 2.5 min, M11 ≈ 1 s, M14 ≈ 5 s, M15 ≈ 1 s, M17 ≈ 1 s, M18 ≈ 3 s, M18b ≈ 1 s, M19 ≈ 2 min, M20 ≈ 18 s, the others about 1 s each). One
ProVerif process at a time. The models follow spec draft 1.

## Status

| Model | Protocol | File | Status |
|---|---|---|---|
| M1 | Device pairing (05 §3, PR-1…PR-4) | `m1-pairing.pv` | done, all properties proved |
| M2 | Signcryption and grant (A8, H4) | `m2-signcryption.pv` | done, all properties proved |
| M3a | Log authorisation and quorum (03 §2, §6, §8; 13 §2, §3) | `m3-log-authorisation.pv` | done, all properties proved; extended for AP 3.5 (time in the proposal, `set-policy`, relay through the attacker) |
| M3b | Account-log fork resolution (03 FR-4/FR-5, 05 §5) | `m3-fork-resolution.pv` | done; **finding F3**: draft-1 FR-5 lets a resolution undo a removal made after the fork point (attacks found); proposed fix proved and implemented (03 FR-5 (v)/(vi), distrust in validation, 05 §5 step 4; tests `TestResolveConditions`, `TestRule_FR_ResolutionCarriesRemovals`) |
| M3c | Fork resolution under the rules before the security review (sanity) | `m3-fork-old-rules.pv` | done; both attacks of the review reproduced |
| M4 | Authorities, recovery codes, AK rotation, head confirmation (C1, 05 §3.1, 07 §4) | `m4-authorities-recovery.pv` | done; F1 fix (head confirmation) and F2 fix (bind over genesis entry hash) proved; L1/L2 kept as the residual full-loss limit |
| M5 | Vault removal and epochs (05 §9, G7) | `m5-epochs.pv` | done, all properties proved; frozen writer kept as the stated limit (HD-9) |
| M6 | External share link (08, 05 §12) | `m6-share-link.pv` | done, all properties proved; offline guessing with link **and** ciphertext kept as the stated limit (W3); sanity attacks S1–S3 found as expected |
| M7 | Request link (18, 05 §13) | `m7-request-link.pv` | done, all properties proved; sender authenticity for leaked links (L1, RL-3) and replays (L2) kept as the stated limits, offline guessing with link **and** server data as M6 W3; sanity attacks S1–S3 found as expected |
| M8 | Verifiable history and attachment chunks (04 HI-1, HI-2, AT-1…AT-3, AP 2.6) | `m8-history-attachments.pv` | done, all properties proved; sanity attacks S1–S3 found as expected |
| M9 | Emergency access: Shamir k-of-n, waiting period, veto (12, AP 3.6) | `m9-emergency-access.pv` | done, all properties proved; withheld veto kept as the stated limit (L1, L2); sanity attacks S1–S4 found as expected |
| M10 | Browser extension: pairing with typed codes, encrypted sessions with counters (14 BX-10…BX-15, AP 2.4) | `m10-browser-pairing.pv` | done, all properties proved; **finding F4** while modelling: with one code (extension → app) the extension pairs with a squatter of the host or socket (S5); fixed by the second code `code_a` (BX-12); sanity attacks S1–S5 found as expected |
| M11 | Break-glass: pre-authorised grant, waiting period on the releasing admin's clock, veto (15 §3, AP 3.10) | `m11-break-glass.pv` | done, all properties proved (request and setup authenticity, no early release, veto per decision); withheld veto kept as the stated limit (L1); sanity attacks S1, S2 found as expected |
| M12 | Email confirmation of share and request links: sealed address, code gate, mailer (18 §10, 08, OI-17) | `m12-mail-confirmation.pv` | done, all properties proved (secrecy unchanged against server, mailer and mail provider; a leaked link alone and a compromised mailbox alone are not enough at an honest server; a link holder never learns the address); the server learning the address with a code request kept as the stated limit (L1); sanity attacks S1–S5 found as expected |
| M13 | Vault- and org-log fork resolution, dropping the own abandoned suffix after an account switch (03 FR-6…FR-10, 05 §5.1, OI-16, OI-65) | `m13-log-fork-resolution.pv` | done, all properties proved (only an authorised resolution is accepted, clients converge on the resolver's branch, no removal undone, TK secret after the switch, an account switch drops only own entries of the abandoned branch); sanity attacks S1–S4 found as expected |
| M14 | Transparency log of account logs: witnesses, per-account sequences, owner monitoring, recovery after total loss, own-device gossip (20, AP 4.2) | `m14-transparency.pv` | done, all properties proved (split view detected with one honest witness, also with k = 2 and one colluding witness; the owner detects any entry another client accepted for one of its positions; a recovering device with a fresh co-signature sees the newest own entry; own devices detect a split through gossip; witnesses learn no account id or tag); one colluding witness with k = 1 kept as the stated limit (L1); sanity attacks S1–S5 found as expected |
| M15 | Broker: OIDC ID token of a CI job for a short-lived credential (22 BR-14…BR-23, AP 4.1) | `m15-broker.pv` | done, all properties proved (only the honest job's valid token for the broker's audience yields a credential, one token one issuance, the credential stays secret); while modelling, the TLS abstraction without record directions let the job's own request come back as its "credential" (a reflection that TLS rules out; the model carries the directions); sanity attacks S1–S7 found as expected |
| M16 | AI agents: approval per use, release to the agent identity, binding to request, destination and window (23 AG-7…AG-12, AG-16, PX-13, AP 4.6) | `m16-agent-approval.pv` | done, all properties proved (injective approval for exactly agent, handle, host, window and request; only allow-listed destinations; a value reaches the attacker only through an approval to a compromised agent; the human approves only what the agent asked; in a dialog the device releases exactly what the human approved there, also when the server swaps envelopes under one request id; the proxy enforces exactly the allow rules the human wrote, AG-16); sanity attacks S1–S6 found as expected; under 1 s |
| M17 | Anchoring after a rotation and the release of an account that cannot anchor (03 AN-1, AN-2, AN-4, SR-4; 05 RV-2b; OI-272) | `m17-anchor-release.pv` | done, all properties proved (an object signed with a superseded identity of an account without the right to anchor is used only if that account signed it or an honest owner or admin released it, although the server holds the account's old and new keys and a removed authority of an admin; an admin's object waits for its own anchor, a malicious admin cannot release it); a malicious admin releasing a member's forged objects kept as the stated limit (L1, the same power as removing the member); sanity attacks S1–S3 found as expected; computed for an org log and for a vault log whose release names a head (03 §5.1, specified, not implemented); ≈ 1 s |
| M18 | AI agents: grant to a broker, short-lived token sealed to the agent (23 AG-17…AG-19; 22 BR-39…BR-42) | `m18-agent-broker.pv` | done, all properties proved (the honest broker mints only for a grant a human approved for exactly that agent, request, role and broker, one token per grant; the agent uses only a token the broker the human approved minted for its own request; a token for an honest agent stays secret, although the attacker is the network between agent and broker and registers machines with any bundle); sanity attacks S1–S5 found as expected; ≈ 3 s |
| M18b | AI agents: SSH certificates of a broker for a key the agent side generated (23 AG-20…AG-22, PX-15…PX-17; 22 BR-42) | `m18b-agent-ssh.pv` | done, all properties proved (the honest broker certifies only the key of a request a human approved, for that agent, request, broker and role, once; a login with a certificate of the honest CA uses a key a human approved for that role; the SSH key of an honest agent stays secret); sanity attack S6 (key from the posted body) found as expected; ≈ 1 s |
| M19 | Recovery after both signature schemes broke: freeze at the HWM, rekey confirmed by the user or by `bind` and PK-4, `bind` with `at` for a fresh client with codes only, identity number between peers (28 W-S, CM-10, CM-14, CM-15, CM-18; 02 §3.4, PK-4, ID-1; 03 AL-15; OI-283 (7)) | `m19-crypto-recovery.pv` | done, all properties proved (past confidentiality holds; a frozen device accepts and delivers envelopes only for key holders the user confirmed or it checked itself, and trusts a g+1 rotation signed by a confirmed g+1 device; a fresh client with a post-freeze code set trusts exactly the genuine history up to `at` and the genuine AK; peers exchange a g+1 TK only with the genuine current identities); while modelling, `bind` alone was found insufficient for a passkey rekey (it does not cover the bundle; PK-4 on the g+1 bundle is needed, S2; 28 W-S step 3 now says so); codes from before the freeze kept as the stated limit (L1); sanity attacks S1–S6 found as expected; ≈ 2 min |
| M20 | Vault-log entries that name the last valid head (03 VL-11, AN-1, AN-4; 04 HD-3, HD-4, HD-11, HD-12; OI-308) | `m20-head-binding.pv` | done, all properties proved (a verifier that holds a removal or release accepts for earlier log positions only heads its signer had seen, the same as every other verifier, and never a chain without the named head; a barrier of a superseded identity counts only with its signer's anchor); a verifier without the entry (L1) and a malicious admin (L2) kept as the stated limits; sanity attacks S1–S6 found as expected; ≈ 18 s |

## Common abstractions and why they are adequate

| Real construction | Symbolic model | Justification |
|---|---|---|
| HPKE base mode, X-Wing, HKDF-SHA-256, ChaCha20-Poly1305 (A7) | `hpke(ek, info, aad, pt, coins)`; `hpke_open` succeeds only with the matching private key **and** the same `info` and `aad` | HPKE base mode is IND-CCA2 for an IND-CCA2 KEM; `info` enters the key schedule and `aad` the AEAD, so a ciphertext opens only under the same `info`/`aad`. Base mode authenticates nobody: the attacker can encrypt anything to anyone, which the model allows. |
| Hybrid signature Ed25519 + ML-DSA-65, both must verify (A4) | one ideal signature `sign/verify`; `getmsg` lets the attacker read the signed message | Requiring both signatures is at least as strong as either one; we assume one is EUF-CMA. Letting signatures reveal the message is conservative. Strict verification (A5) is an implementation property tested with Wycheproof. |
| `kid = H(LABEL("kid") ‖ CBOR(bundle))` (A6), `H` = SHA-256 | free constructors `kid(spk, ek)`, `H(x)` | collision resistance and one-wayness; a bundle cannot be substituted for a given kid. |
| HKDF, HMAC (A1, C2) | free constructors `kdf_pair(p)`, `mac(k, m)` | PRF / unforgeable MAC. |
| Codes with 130 random bits (A10) | fresh names | 130 bits are out of reach of offline guessing; the symbolic model has no guessing attacks (none are needed at this entropy; low-entropy secrets would need `weaksecret`). |
| A9 deterministic authority keys from a secret | `skgen(secret, id)`, `dkgen(secret, id)` | whoever knows the secret knows the keys; nobody else does. |
| CBOR encoding, labels | tuples with a leading constant label | assumes deterministic, injective encoding (01 §6, A12) and distinct labels per purpose (01 §7). |
| Signed logs (03) | M2: private tables filled only by validated log entries; M3, M4, M5: explicit entries `(label, log, seq, prev, type, body)` chained by `H`, signatures over the entry, bounded length; a validated prefix is a constant head plus the state it implies | entry_hash excludes signatures (03 §1), so signature-set changes do not change it (by construction); see each model for the bounds. |
| The client's validated state of a prefix (M3) | private constructor (`adm(id)`, `cert(kid, kind, status)`) whose instances are published | the facts are public, only the honest client's own validation could create them; the attacker cannot forge new ones. Replaces disjunctions over all authorities (faster saturation). |

## M1 — pairing (`m1-pairing.pv`)

Protocol as in 05 §3 (draft 1): N creates authority id `a`, bundle `B_N` and pairing code `p`; `K_p = KDF(p,
"pairing")`, `pid = KDF(p, "pairing-id")`; N uploads `U = {pid, account, a, B_N}` with `mac_u = MAC(K_p,
"pairing-upload", U)`; E checks it (PR-1), appends `add-authority(a, B_N)` with head = its entry hash, and replies
with `env = SC(E → B_N, ctx {op: "ak", account, entry: head, pairing: pid}, {ak, handover})` and `mac_c = MAC(K_p,
"pairing-confirm", {pid, account, a, kid(B_N), kid(E), head, H(env)})`. N checks `mac_c` (PR-2), checks that the log
entry with hash `head` is `add-authority(a, B_N)` signed by `env.sender` (PR-3) and opens `env` (PR-4).

| ID | Query | Result |
|---|---|---|
| P1 | `attacker(AK)`: secrecy of AK, also when `p` **and** E's long-term keys leak after the pairing (phase 1) | true (secret) |
| P2 | `inj-event(EAcceptN(AK, bN)) ==> inj-event(NUpload(bN))`: E accepts only the bundle an honest N uploaded, once | true |
| P3 | `inj-event(NAccept(bN, kid_E, head, AK)) ==> inj-event(ESend(bN, kid_E, head, AK))`: N accepts exactly E's identity, E's log head and E's AK, in exactly this pairing | true |
| S1 | sanity: N without the check of `mac_c` accepts a server-chosen identity, head and AK (PR-3 alone does not help: the server signs its own entry) | false (attack, as expected) |
| S2 | sanity: E without the check of `mac_u` sends AK to a server-chosen bundle (separate key `AKs2`) | false (attack, as expected) |

Model-specific choices: the out-of-band transfer of `p` is modelled by **scoping** (each ceremony creates `p` and
gives it to one N and one E process). A `[private]` channel would be equivalent in the real world but ProVerif's
abstraction lets a private message be received many times, which makes the injectivity proof fail spuriously. The log
before E's entry is a fresh public predecessor hash per session, so the head is a fresh public value (the server knows
all heads; the property is that N gets E's current head, not an older one). E's direction can only agree on `B_N`: N
learns `kid_E` and the head after its upload, and the protocol has no third message. Not modelled: the encrypted
device name, storage hints, the handover content, `ak_commit` (AK-2), PR-5/PR-6 (single use, UI).

The requirements the proof relies on are now in the spec (PR-2): distinct MAC labels, account id in both MACs, the
confirm MAC covers `B_N`, `kid_E` and the head (draft 1 also adds `pid`, `a` and `H(env)`, all modelled).

The handover's RP ID (07 HO-5, 02 RI-3; decision 2026-11-25) is one more field of the handover inside `env`. The
model represents the handover by the head it carries; the RP ID has the same protection as that head (the SC
signature of E over the payload, `H(env)` under `mac_c`), so P3 covers its authenticity as it covers the head's, and
the model was not changed or re-run for it. The same holds for the confirmation envelope of M4 (`mac_r` over
`H(env)`).

## M2 — signcryption and grant (`m2-signcryption.pv`)

SC exactly as A8; the grant `SC(admin → member, ctx = {grant-tk, vault, epoch, member}, TK)`; `tk_commit =
H("tk-commit" ‖ vault ‖ epoch ‖ TK)` in the epoch entry (H4). Every honest principal is both admin of its own vaults
and member of any vault, with one identity key pair (cross-role confusion is in scope). The attacker can create
principals, receive grants from honest admins (malicious member, event `GrantToOther`) and own vaults (malicious
admin, event `CorruptVault`), choosing `tk_commit` freely but once per epoch.

| ID | Query | Result |
|---|---|---|
| Q1 | a TK accepted by an honest member is unknown to the attacker unless that vault epoch was granted to an attacker bundle or the vault has a malicious admin | true |
| Q2 | member M accepts (vault, epoch, TK) from A ⇒ honest admin A sent exactly this TK for this vault, epoch **and member M** (or malicious admin) | true |
| Q3 | no surreptitious forwarding: the signature M accepted was produced by the admin **for M** (a malicious member B that received a genuine envelope cannot make C accept it) | true |
| Q4 | `tk_commit` consistency: two honest members accepting a TK for the same vault and epoch accept the same TK, **even with a malicious admin** | true |
| S1 | sanity: plain PKE (no signature, no `tk_commit`) lets the server inject a TK | false (attack) |
| S2 | sanity: without the `tk_commit` check a malicious admin gives two members different TKs for one epoch (H4) | false (attack) |
| S3 | sanity: if neither the signed message nor `ctx` names the recipient, a malicious member forwards its envelope to C | false (attack) |

Model-specific choices: vault-log validation is abstracted by private tables `vaultAdmin(vault, admin bundle)` and
`logEpoch(vault, epoch, tk_commit)` that only honest vault creation (or the malicious-admin process) can fill; this is
"the client has validated the log" (M3) and "all honest clients see the same log" (no fork; G6). Epochs are fresh
names; in the malicious-admin process the epoch name is created **after** the attacker chooses the commit, which is how
ProVerif learns that an epoch has one commit. Replays of a genuine envelope to the same member are harmless, so the
authentication is non-injective by design.

## M4 — authorities, recovery codes, rotation, head confirmation (`m4-authorities-recovery.pv`)

Account with four authorities: D1 (device, random keys), D2 (device), P (PRF passkey, A9 keys from its secret) and R
(recovery code, A9 keys from the code bits). The genesis entry (genesis kid of identity 0, genesis device D1,
`ak_commit_0`) is signed by identity 0 and D1 (AL-1); the add-authority entries for D2, P and R are collapsed into one
entry signed by D1 whose records carry bind tags over `{account, genesis entry hash, authority, kind}` (AB-1, 02 §3.4
after F2). AK0 reaches D2, P and R by SC from D1 naming that entry (AK-3); the identity-0 seed is stored as
`Wrap(AK0, …)` (ID-K1). The owner removes D2 and R and rotates: `rotate` (active {D1, P}, `ak_commit_1`, new
identity ID1) signed by D1 **and** ID1 (03 §4.2); AK1 by SC(D1 → P) naming the rotate entry. Then D2's keys and R's
code leak. The owner keeps signing with D1 and P. A **fresh device U** unlocks with P on whatever log the server
presents (genuine, forked after the additions, rolled back to them, or with a fabricated genesis), checks AL-2 (an
authority kid never equals the genesis identity kid), `bind` over the presented genesis entry hash (AB-2), AK-3 and
`ak_commit` (AK-2), appends its own `add-authority` signed by P (AL-12) and runs the head confirmation of 05 §3.1 with
D1: code `c` typed into D1, `Q`/`mac_q` (CF-1), D1 checks `Q.entry` and `Q.head` against its validated log (CF-2),
`SC(D1 → U, ctx {op: "confirm", account, entry})` and `mac_r`; U checks `mac_r`, that D1's head extends its copy and
that the sender is an active device at that head (CF-3). Only then does U act (UC-2).

| ID | Query | Result |
|---|---|---|
| R1 | secrecy of AK1 and of the epoch-1 identity key against the holder of the removed authorities' secrets and all old envelopes and wraps | true (secret) |
| R2 | a device that has seen the rotation accepts a later entry only if an honest remaining authority (or the honest new device, with P) signed it | true |
| R3 | that device accepts as the epoch-1 AK only the genuine AK1 | true |
| B1 | AB-3 after F2: a fresh client never accepts a fabricated genesis entry (`FreshAcceptGenesis(h) ==> GenuineGenesis(h)` on the genesis entry hash), although every removed authority holds the identity-0 key | true |
| **C1** | **F1 fix:** a fresh client that completed head confirmation acts only with the genuine current AK1 — never with a forked, rolled-back or fabricated AK | **true** |
| **C2** | the confirmed fresh client's AK came from the entry the honest owner signed (its log is the genuine one) | **true** |
| — | reachability: the honest confirmation completes (C1/C2 are not vacuous) | `not event(FreshActs)` false, as expected |
| S1 | sanity: without rotation the holder of a removed authority learns the AK in use (`AK0`) | false (attack) |
| S2 | sanity: a device whose state shows no rotation accepts entries signed by the removed authority | false (attack) |
| L1 | **residual limit (F1)**: an *unconfirmed* fresh client holds a forked AK — a `rotate` after the genuine additions signed by the removed device D2, which was active at that point (fork after addition); this is the only state available in full-loss recovery (CF-5) | false (attack) |
| L2 | **residual limit (F1)**: same with a rollback to the additions (AK0, known to the removed authority) | false (attack) |

Model-specific choices:
- Bounded chain: genesis, one collapsed additions entry, one rotate, one later entry; seq values are constants; positions in the authority list encode
  the kind (first two are devices). The fresh client handles one entry after the prefix, so the fork it sees is
  signed by a removed **device** (D2). A fork by R alone needs one more entry (R adds an attacker device that signs
  the `rotate`) and is not run; the confirmation argument does not depend on who signed the fork.
- The removal entries (`remove-authority`, AL-4) are folded into the `rotate` body (active set); before the
  compromise only honest authorities sign, so this loses nothing.
- **No phases.** "The stateful device validated r1 before the removed secrets leaked" is modelled by starting the
  stateful device (and the confirming device D1) from that validated state (head h1, active set, rotate signer,
  `ak_commit_1`); the secrets leak at once. With ProVerif phases the larger draft-1 terms made saturation explode
  (every public hypothesis exists in a phase-0 and a phase-1 variant; > 10 min without result). The encodings are
  equivalent for these properties: before the leak only honest authorities sign, so r1 is the only rotate a device
  could have validated. Secrecy and correspondence queries are grouped so the clauses are saturated once per group.
- The code `c` goes to exactly one fresh client and one confirming device (scoping, as in M1). D1's head after
  validating U's entry is that entry, and U requires `head_D` = its own entry (bounded form of "extends its copy").
- Not modelled: the handover content, names and the history display of CF-5, CF-6 (`largeBlob`), AL-2's separation
  of authority and identity kids beyond the fresh client's checks on the genesis device and D2's slot, fork resolution (05 §5; modelled in M3b), recovery with the code itself as acting authority.

## M3a — log authorisation and quorum (`m3-log-authorisation.pv`)

An org log (the rule is the same for every log kind: an entry counts only if its signer set is authorised in the
state after `seq − 1`, SR-4, LV-6). The client has validated the log up to `h0`: owners/admins O1, O2 (honest) and M
(malicious, key given to the server), threshold `t = 2` (phase 3). The server serves `e1` (seq 1) and `e2` (seq 2).
Types: `t_plain` (one owner/admin; stands for add-member as member, set-group, a vault grant), and the quorum types
`t_addadmin`, `t_remove` (of an admin), `t_setthr` and `t_setpol` (set-policy, AP 3.5). Quorum entries carry
`proposal: {id}` and `time`; the client reconstructs `Proposal = {log, type, body, base = (seq − 1, prev), id, time}`
(QU-1), requires distinct signers that are owners/admins
after `seq − 1`, at least `threshold` of them (QU-2), and a fresh id (QU-3). Honest admins approve any proposal the
server shows them, but only against their own validated state `h0` (a proposal is signed for the position at which
its signer reviewed it, 13 QR-5). The proposal relay of QU-5 (13 §2) is the attacker's channel: proposals reach the
admins and approvals reach the client only through the server, which can forge, replay, reorder, withhold them and
assemble entries from the approvals it holds.

| ID | Query | Result |
|---|---|---|
| A1 | chain: an entry at seq 2 signed by an admin that was not admin at `h0` is accepted only if an honest admin approved the quorum proposal (at base `h0`) that made it admin | true |
| A2 | every quorum entry accepted at seq 1 — and at seq 2 after a plain or remove entry — was approved by an honest admin for exactly this log, type, body, base and id, although one admin is malicious (covers removing an honest admin) | true |
| A2′ | at seq 2 after an entry that added an admin or lowered the threshold: the entry itself or that delegating entry was approved by an honest admin | true |
| A3 | threshold: a seq-2 quorum entry with one signature is accepted only if an honest admin approved lowering the threshold to one at `h0` | true |
| A4 | policy: a `set-policy` accepted at seq 1 was approved by an honest admin for exactly this policy at `h0` (no downgrade by M and the server alone) | true |
| S1 | sanity: without distinct signers (QU-2) M alone passes a quorum entry | false (attack) |
| S2 | sanity: without `base` in the proposal an honest approval is replayed at seq 2, after an entry its signer never saw | false (attack) |
| S3 | sanity: without `time` in the proposal the server varies the time of an approved entry (13 QR-9) | false (attack) |
| S4 | sanity: with `set-policy` as a plain entry, M alone downgrades the policy | false (attack) |
| — | reachability of quorum acceptance, the chain, the lowered threshold and a policy | `not event(...)` false, as expected |

Model-specific choices: identities are `ident(pk)` with one ideal signature key (account-log signer resolution, SR-2,
is M4's subject; AN-1 anchoring in org and vault logs is M17's); LV-6's "no extra signature", QU-4 (display, expiry) and the late landing of 13 QR-9 are not modelled; the relay is the attacker's channel. All of A1–A4 hold with the proposal fields the client checks before it signs (QR-5). The
first run stated A2 for seq 2 without A2′ and ProVerif found the expected "attack": once an honest admin approved
adding an attacker identity as admin, or lowering the threshold, the server and M pass quorum entries on their own.
That is the intended semantics of delegation, so the property was split into A2 and A2′.

## M3b — account-log fork resolution (`m3-fork-resolution.pv`)

Setting (03 FR-4, FR-5 as amended after the security review of phase 1; 05 §5): a client D holds its own branch A as
its acknowledged copy; the server forked the log at `f = 1` and serves a candidate branch B with a `resolve-fork`.
Prefix (seq 0, all active): D, Y (devices, honest), RC (recovery code, honest), XD (device) and XR (recovery code).
A: `a1` (seq 1, a benign entry by D), `a2` = `remove-authority(XD, XR)` + `rotate` by D (seq 2). XD (stolen device)
and XR (used code) are compromised. B (bounded): `b1` add-authority (seq 1), `b2` resolve-fork, `b3`
remove-authority of two authorities (folded, one signer; pending rotation, AL-5), `b4` rotate; after a switch D adopts
the AK of `b4` (AK-3), syncs one more `add-authority` and rotates itself, sealing a fresh AK3 to every authority
active on B except itself and its distrust set (FR-5). Honest resolution (05 §5): the user resolves on Y with RC and
keeps Y's branch (Y never saw A's removal); RC signs the resolve-fork and the removals the user confirms
(attacker-chosen), Y rotates with a fresh identity and AK2 sealed to every authority active on B (AL-6).

Two client modes: `m_draft` is FR-5 exactly as written in draft 1 (and as implemented in `logs.AccountLog.Resolve`
and `account.Device.AcceptResolution`); `m_fix` adds the fix proposed in F3.

| ID | Query | m_draft | m_fix |
|---|---|---|---|
| FR1 | every accepted resolution carries a resolve-fork signed by the honest recovery authority: a removed authority with the server alone never gets a resolution accepted | true | true |
| FR2 | the identity installed by the accepted branch is the honest resolver's | **false (F3)** | true |
| FR3 | no authority removed in A is active on the accepted branch | **false (F3)** | true |
| FR4 | the AK D adopts from the accepted branch is secret | **false (F3)** | true |
| FR4h | same, when every entry of B after the fork was signed by honest authorities (no forged entry at all) | **false (F3)** | (implied by FR4) |
| FR5 | the AK D seals after the switch (distrust applied) is secret | **false (F3)** | true |
| — | reachability: an honest resolution is accepted and D rotates after it | — | `not event(...)` false, as expected |

## M3c — the rules before the security review (`m3-fork-old-rules.pv`)

Sanity model for M3b: the old client switched whenever B was valid on its own and carried a resolve-fork abandoning
an entry of A, with AL-9 checked on B only. B has one more entry before the resolve-fork (`b1` add-authority, `b2`
any entry, `b3` resolve-fork, `b4` removal, `b5` rotate). No honest party rotates, so any accepted rotate installs an
attacker identity.

| ID | Query | Result |
|---|---|---|
| S-old1 | used recovery code: XR adds an attacker device on B, resolves abandoning `a1` itself, the device removes D and rotates | false (attack found, exactly the review's trace) |
| S-old2 | stolen device: XD adds a recovery authority of its own on B, which resolves abandoning `a2` (it is active after `a2.seq − 1` on B); XD removes D and rotates | false (attack found, exactly the review's trace) |

Model-specific choices (M3b, M3c): the client's knowledge of the prefix and of A is the private constructor
`cert(kid, kind, status in A)`; signers of B after `b1` are prefix authorities in M3b (in both modes `b1` must be
signed by an authority active in A, so the added `k1` is Y's own passkey, which never signs); the resolver's
envelope for `k1` is omitted (only its honest holder could open it); removals are folded into one entry; seq values
are constants. These bounds cover both review attacks (M3c) and the attacks of F3 (M3b); longer branches (several
resolve-forks, nested forks, re-added kids) are left to the harness (`TestResolveConditions`).

## M5 — vault removal and epochs (`m5-epochs.pv`)

Shared vault with admin A (honest), writers B and C (honest) and R, a member that is removed and colludes with the
server (it keeps TK0, its keys and every stored envelope). Epoch 0: TK0, `tk_commit_0`, grants to B, C, R (VL-3).
Then `revoke(R)` + `rotate(epoch 1, tk_commit_1)` with SC envelopes for the remaining principals only (VL-4, VL-5,
05 §9). B has validated the rotation (state: epoch 1): it accepts a TK only from an envelope of the admin naming the
vault, epoch 1 and B whose `tk_commit` matches (VL-6), and writes a new revision under it with header `{vault, item,
rev, epoch}` (IT-1, IT-6, VL-8). C is frozen at epoch 0 by the server.

| ID | Query | Result |
|---|---|---|
| E1 | TK1 is secret against R and the server (G7: a removed member does not learn the TK of later epochs) | true (secret) |
| E2 | a new item written by B, which saw the rotation, is secret against R and the server (it never encrypts under the old epoch) | true (secret) |
| E3 | the TK B writes with is the admin's epoch-1 TK (agreement on epoch and TK) | true |
| S1 | sanity: a writer that does not bind the epoch (takes it from the envelope's ctx, checks that epoch's commit) is served the replayed epoch-0 grant and writes under TK0 | false (attack) |
| L1 | **stated limit (G7 conditional, HD-9, AN-3):** C, from whom the server withholds the revoke + rotate, writes under TK0, which R reads | false (attack, expected) |
| — | reachability: B writes | `not event(BWrites)` false, as expected |

Model-specific choices: as M2 for SC and `tk_commit`; the writer's vault log is its validated state (as in M4:
before the rotation only the honest admin signs); the item key IK (IK-1) is folded into TK (an IK wrapped under TK
is as secret as TK). Readers' rejection of old-epoch revisions after a head that references the rotation (HD-4,
IT-6) is a head-chain property tested in the harness (`TestRule_H1_HeadOrdering`, `TestRule_G7_RemovedMember`).

## M6 — external share link (`m6-share-link.pv`)

Protocol as in 08 §2–§5: the sender derives `K ‖ A = HKDF(K_link [‖ PBKDF2(pw, id)], id, "share-key" ‖ mode)`,
uploads `(id, meta, CAEAD-GCM(K, "share", meta, content), V = H("share-access" ‖ A))` to the server and gives the
link `(mode, id, K_link)` to the recipient over a private channel (the URL fragment, out of band) and the password over
another. The recipient sends `(id, A)` to the server, receives `(meta, blob)` from it, checks `meta.id` and the mode
and opens with the meta as AD. The server is the attacker: it gets every upload and every `A`, and answers the
recipient with anything it likes.

| ID | Query | Result |
|---|---|---|
| C1 | `attacker(Cplain)`: content of a link without password secret against server and network | true |
| C2 | `attacker(Cpwleak)`: content secret when the password leaks (only `K_link` protects it) | true |
| C3 | `attacker(Clink)`: content of a password link secret when the **link** leaks (the password is a strong name here) | true |
| A1 | `Accepted(id, meta, x) ==> Created(id, meta, x)`: the recipient accepts only the sender's meta and content for exactly that id (integrity, authenticity, no replay of another link) | true |
| W1 | `weaksecret pwW1`: the server alone (meta, blob, `V`, every `A`) cannot test password guesses offline | true |
| W2 | `weaksecret pwW2`: a link holder facing the **honest** server (which answers only to the right `A`; the recipient's request runs over TLS) cannot test guesses offline | true |
| W3 | `weaksecret pwW3`: link holder **and** ciphertext/`V` can test guesses offline | false (documented limit: one PBKDF2 run of 600 000 iterations per guess) |
| S1 | sanity: a "password" link whose key ignores the password falls to the link alone | false (attack, as expected) |
| S2 | sanity: a verifier over the password alone (`V = H(P)`) lets the server test guesses offline | false (attack, as expected) |
| S3 | sanity: without the meta as AD the server changes expiry or view limit undetected | false (attack, as expected) |
| R1 | reachability of acceptance (plain and leaked-link scenarios, honest server of W2) | reachable |

Model-specific choices: weak secrets are checked for **offline** guessing only (ProVerif's `weaksecret`); online
guessing against the honest server is bounded by the lock after 10 failures (SL-12) and the rate limit (SL-15),
which the symbolic model does not count. Expiry, view limits and revocation are server-enforced only (SL-3) and are
deliberately not properties. Not modelled: the page itself (a malicious server can serve a page that exfiltrates
`K_link`, the accepted risk of 08 §1), content padding, the CBOR encodings (injective, as in every model).

## M7 — request link (`m7-request-link.pv`)

Protocol as in 18 §3–§6: the requester creates `(sk, pk)`, derives `K_form ‖ A = HKDF(K_link [‖ PBKDF2(pw, id)], id,
"request-key" ‖ mode)`, uploads `(id, terms, CAEAD-GCM(K_form, "request-meta", terms, form), V, state)` where the form
carries `pk` and the state is `Wrap(AK, "request-sk", {request: id}, {sk, vault, terms, form})`, and gives the link
`(mode, id, K_link, pin = H(terms, form))` to submitters over a private channel. The submitter fetches terms and blob
with `A`, checks the id, the mode, opens the form and compares the pin, then sends `HPKE(pk, info = id, aad = pin, x)`.
The requester's inbox takes `(id, state, submission)` from the server, unwraps the state under AK with the id in the
AD, recomputes the pin and opens. The server is the attacker; AK is private to the requester's account.

| ID | Query | Result |
|---|---|---|
| C1 | `attacker(SubPlain)`, `attacker(SubPw)`: a submission is secret against server and network | true |
| C2 | `attacker(SubLeak)`: secret even when link **and** password leak to the server (the pin stops key substitution) | true |
| A1 | `Accepted(id, vault, x) ==> Submitted(id, x) ∨ Leaked(id)`: the requester accepts only what a submitter of that link submitted, unless the link leaked (the server alone can submit nothing: it knows neither `pk` nor the pin used as aad) | true |
| A2 | `FormSeen(id, terms, form) ==> FormCreated(id, terms, form)`: the submitter sees exactly the requester's terms and form, also for leaked links | true |
| A3 | `Accepted(id, vault, x) ==> Created(id, vault)`: the target vault is the one chosen for exactly that request (wrap AD) | true |
| W1 | `weaksecret pwW1`: the server alone cannot test password guesses offline | true |
| W2 | `weaksecret pwW2`: a link holder facing the **honest** server cannot test guesses offline | true |
| W3 | `weaksecret pwW3`: link holder **and** server data can test guesses offline | false (documented limit, as M6 W3) |
| L1 | `Imported(id, x) ==> Submitted(id, x)`: sender authenticity without excluding leaked links | false (RL-3: anyone with the link can submit) |
| L2 | `inj-event(Accepted) ==> inj-event(Submitted) ∨ Leaked`: no replay | false (the server replays a stored submission; server-enforced only, 18 §6) |
| S1 | sanity: a page that skips the pin check, link leaked → the server substitutes its key | false (attack, as expected) |
| S2 | sanity: `pk` in clear at the server **and** an aad the server knows → the server submits | false (attack, as expected) |
| S3 | sanity: terms neither AD nor pinned → the server changes expiry or limit undetected | false (attack, as expected) |
| R1 | reachability of acceptance (plain and password link, honest server of W2) | reachable |

Model-specific choices: HPKE suite 1 (X25519) is an ideal public-key AEAD; its post-quantum gap (18 §2) is
computational and outside the symbolic model. Online guessing, expiry, the submission limit, revocation and the lock
are server-enforced only and not counted (as M6). Draft-1 05 §13 said the server could submit because it stored `pk`;
the model shows that already the secret aad (the pin, over the sealed form) prevented that, and v1 additionally keeps
`pk` inside the sealed form (S2 needs both to be public). Not modelled: the page itself (R10), padding, CBOR
(injective).

## M8 — verifiable history and attachment chunks (`m8-history-attachments.pv`)

Protocol as in 04 HI-1, HI-2 and §4 (AP 2.6). The honest writer W signs every revision `(hdr, CAEAD(TK, hdr,
content), sign(skW, (hdr, H(body))))` with `hdr = (vault, item, rev, prev)`, `prev` = hash of the previous blob.
W writes revision 0 and then, in unboundedly many sessions, a revision 1 on top of it and a revision 2 on top of
that revision 1: the server therefore holds validly signed revisions 1 that lost a race (SY-3). The reader R has
accepted a revision 2 and verifies the revision 1 the server serves (HI-2). Attachments: W writes two-chunk and
one-chunk files with a fresh id and `K_att`, chunk AD `(vault, item, att, index, last)` and the reference
`(att, n, H(ct_0), …, K_att)` inside a signed revision; R takes the reference from a verified revision and the
chunks from the server (AT-10).

| ID | Query | Result |
|---|---|---|
| H1 | `Hist(hc, r, m) ==> Links(hc, hp) && Sealed(hp, r, m)`: R accepts as revision 1 behind its revision with hash `hc` only the revision W linked from exactly that revision (no swap with a race loser, no reordering) | true |
| H2 | `attacker(hsecret)`: the history content is secret against the server | true (secret) |
| A1 | `RFile2(att, x0, x1) ==> WFile2(att, x0, x1)`: R accepts a two-chunk file only as W wrote it (no reordering, substitution or mixing) | true |
| A2 | `RFile1(att, x) ==> WFile1(att, x)`: no truncation of a two-chunk file to a one-chunk file | true |
| S1 | sanity: without the `prev` check R accepts a race loser as history | false (attack, as expected) |
| S2 | sanity: chunk count from the server and no `last` flag in the AD: the first chunk passes as a complete file (truncation) | false (attack, as expected) |
| S3 | sanity: no hash list and neither index nor `last` in the AD: the chunks pass in another order | false (attack, as expected) |
| R1 | reachability of both acceptances | reachable |

Model-specific choices: write rights at vault-log positions (IT-3, M3, M5) are folded into "signed by W"; IK is
folded into TK as in M5; `K_att` travels inside the revision instead of `Wrap(IK, "att", …)` (an IK-wrapped key is as
secret as IK). Mixing chunks of different attachments needs no separate sanity check: every attachment has a fresh
`K_att` (AT-1), so foreign chunks do not open. Not modelled: withholding (availability: the reader reports
`ErrMissing`, 04 HI-4, AT-10), the padding classes and sizes (AT-2, implementation tests), the head chain that makes R's
current revision authentic (HD-2…HD-7, tested in the harness), purge (TR-5, an honest-server property) and HD-5a
(flat-hash authentication of a purged triple, argued in 04 and tested in `core/items`).

OI-77 (content-addressed blob storage, 04 SY-6) changed no message and no check of the protocol: the attacker server
of this model already stores every race loser next to the revision 1 that W chained and serves R whichever it
likes, which is what an honest server now does too (it keys blobs by `(item, rev, H(blob))` and readers name the hash).
The model was re-run unchanged after the change (all results as above).

## M9 — emergency access (`m9-emergency-access.pv`)

Protocol as in 12 §2–§7 with `k = 2` of `n = 3` trustees. The owner's device D appends the emergency authority (record
with the derived bundle, `k`, the waiting period and the trustees' identity keys standing for their `AccountRef`s),
seals AK to it and one Shamir share per trustee by SC from the owner's identity. A requester signs a request; an
approving trustee opens its share, checks the request (listed trustee, not itself, signature, exact authority and
entry), records its first sight, and validates the owner's log during the waiting period and again at its end; only
without a removal of the emergency authority does it release its share by SC to the requester. The requester
combines its own share with one release, checks the derived kid, opens the AK envelope and signs the activation
entry `add-authority(new device)` with the emergency authority, which another owner device validates. The veto is
the owner's `remove-authority` of the emergency authority followed by a rotation whose AK (`AK2`) goes to no removed
authority. The attacker is the server **and** trustee T3 (`k − 1` trustees: T3's identity keys are public) **and**
the superseded identity of trustee T2 (review of AP 3.6, EA-30): T2 rotated before the setup (its share is sealed to
the current identity) and its old identity keys leaked. An approver validates T2's log as a copy that contains the
rotate signed by T2's device ("fresh") or one the server kept before it ("stale", the AN-1 limit), and accepts a
request only from the current identity of a listed trustee in that copy, never from its own account (current or
superseded identity). The requester accepts a release from any identity of a listed trustee (EA-24).

| ID | Query | Result |
|---|---|---|
| E1 | `attacker(S) ==> Release(T1, T3) ∨ Release(T2, T3) ∨ Release(T1, IT2o)`: the server, `k − 1` trustees and a leaked superseded identity learn the emergency secret only if an honest trustee released its share to the malicious one, or released to the superseded identity from a stale copy (L3) (a release to an honest requester stays secret) | true |
| E2 | the same for the AK sealed to the emergency authority | true |
| A1 | `AcceptActivation ==> Combined(t, r) ∨ Release(T1, T3) ∨ Release(T2, T3) ∨ Release(T1, IT2o)`: an owner device accepts an activation entry only if an honest trustee combined or released (no activation without `k` trustees; authenticity of the activation entry) | true |
| A2 | `Combined(t, r) ==> Requested(t, r)`: an honest requester combines only for its own request | true |
| Q1 | `Seen(T1, T2, r) ==> Requested(T2, r)`: no request in an honest trustee's name | true |
| Q2 | `SeenIn(T1, IT2o, fresh)` unreachable: a trustee whose copy of T2's log shows the rotate never accepts a request signed by T2's superseded identity (EA-30) | true |
| V1 | within one approval, a removal the trustee validated during the waiting period or at its end excludes the release (two queries, per log state seen) | true |
| V2 | `VetoAccepted(e) ==> Veto(e)`: a veto the trustee accepts was signed by the owner | true |
| F1 | `attacker(AK2)`: the AK after the veto's rotation stays secret although `S` can leak (L2) | true |
| L1 | documented limit: the server withholds the veto from a trustee, which releases after the owner vetoed | false (attack, as expected; 12 E3, 00) |
| L2 | `attacker(S)`: reachable through L1 and through an honest release to the malicious trustee (the legitimate `k`-trustee case) | false (as expected) |
| L3 | documented limit (03 AN-1): a trustee whose copy of T2's log the server keeps before the rotate (and that never saw it) accepts the old identity's request | false (as expected; 12 EA-30) |
| S1 | sanity `k = 1`: every share is `S` | false (attack, as expected) |
| S2 | sanity: the owner seals one share to a key the server holds | false (attack, as expected) |
| S3 | sanity: a trustee client without a waiting period releases at once; the owner's veto arrives too late | false (attack, as expected) |
| S4 | sanity: the veto's rotation also seals the new AK to the removed emergency authority | false (attack, as expected) |
| S5 | sanity: a trustee without the EA-30 check accepts the leaked superseded identity's request although its copy shows the rotate | false (attack, as expected) |
| R1 | reachability of an honest release, a combination and an accepted activation | reachable |

Model-specific choices: Shamir with `k = 2` is a constructor `share(S, x)` without a destructor and a `combine` that
succeeds for two shares of the same secret with different indices (one share reveals nothing, the information-
theoretic property tested in `core/crypto`). The waiting period is ProVerif phase 0 and its end phase 1: no message of
the attacker ends it, which is what counting on the trustee's own clock from its own first sight achieves (EA-14,
EA-15); S3 shows that without it a veto comes too late. ProVerif conflates replicated sessions that received the same
messages, so V1 is stated for one non-replicated approver instance and carries the log states it saw; the high-water
mark that keeps a once-seen veto across sessions (FR-2) is the freshness abstraction of M4, not modelled again. Only
T2's identity rotates, once and before the setup (T2's log is folded into its signed rotate); the owner's log is folded into the signed add-authority and removal (log validation: M3a,
M4); several waiting periods, the server-side gates (EA-27, honest-server defence in depth) and the CF-5 confirmation
of the activated device are not modelled. F1 holds by construction once no envelope carries `AK2` to the removed
authority; S4 is its sanity check. The run takes about 2.5 min.

## M11 — break-glass (`m11-break-glass.pv`)

Protocol as in 15 §3 (M10 is the browser extension). Vault admin A designates two responders in the
vault log (`breakglass`, signed): an honest one and a malicious one whose keys are public. A responder signs a
break-glass request. The releasing admin client C accepts a setup only if A signed it and a request only if its
requester is the setup's responder and the signature verifies, records its first sight, validates the vault log
during the waiting period (phase 0) and again at its end (phase 1), and only without an `end-breakglass` of that
setup signed by admin V does it release: a grant whose TK envelope is an SC from C to the responder's bundle, bound to
the request hash. The attacker is the server plus the designated malicious responder.

| ID | Query | Result |
|---|---|---|
| B1 | `Release(RH, h) ==> Requested(h)`: a release to the honest responder only for a request it made | true |
| B2 | `Release(p, h) ==> SetupMade(p)`: every release follows a setup an admin made for that responder | true |
| B3 | `attacker(TK) ==> Release(M, h)`: the server learns the vault key only through a release to the malicious responder | true |
| W1 | `attacker(TK) phase 0`: no early release, also with a designated malicious responder and full control of the server | true (not derivable) |
| V1 | within one release decision, an `end-breakglass` the client validated during the waiting period or at its end excludes the release (two queries) | true |
| V2 | `VetoAccepted(s) ==> Veto(s)`: a veto the client accepts was made by a vault admin | true |
| L1 | documented limit: the server withholds the veto from the releasing client, which releases after an admin vetoed | false (attack, as expected; 15 BG-10, 00) |
| S1 | sanity: a client without waiting period releases during phase 0 | false (attack, as expected) |
| S2 | sanity: a client that does not check who signed the setup releases to a responder the server names | false (attack, as expected) |
| R1 | reachability of a release to the honest responder | reachable |

Not modelled: uniqueness of the request in the log (AR-7, tested in `core/logs` and the harness), several waiting
periods and the persisted first sight, the high-water mark that keeps a veto once seen (FR-2), several setups of
one responder over time and the binding of a request to its setup (15 BG-3 entry time, BG-4 record kept until
expiry; tested in `core/access`, `core/sync` and the harness, `TestAttack_BG_RevivedRequest`).

## M12 — email confirmation of share and request links (`m12-mail-confirmation.pv`)

Protocol as in 18 §10 (MC-1…MC-16) on top of M6 and M7: the creator derives `K ‖ A ‖ K_mail` from the link (one
HKDF call, MC-2), seals the address as `E = CAEAD-GCM(K_mail, "share-mail", kind ‖ id, address)` and uploads `E` with
the link. The page asks for a code with `(id, A, K_mail)`; the honest server checks `A`, stores the hash of a fresh
code and passes `(kind, id, E, K_mail, code)` to the mailer through the queue (a private channel: the database); the
mailer opens `E` and mails `(kind, code)` to the address (a private channel per address). The honest server releases
the blob (share link) or the form and accepts a submission (request link) only with `A` and a code it issued for that
link. The attacker is the network, and per scenario also the server with the mailer and the mail provider, a holder
of the leaked link (and password), or a reader of the recipient's mailbox. Honest pages talk to the honest server over
TLS (a private channel per session, as M6 W2). The password is folded into the link (MC-2 derives `K_mail` like `K`
and `A`); M6 and M7 cover password guessing. Runtime under 1 s.

| ID | Query | Result |
|---|---|---|
| C1 | `attacker(Cmal)`: content secret against server, mailer and mail provider together (link private): the email factor adds no key material and takes none away | true |
| C2 | `attacker(Cgate)`: with the email factor a leaked link (and password) is not enough against the honest server and mailer | true |
| C3 | `attacker(Ccomp)`: a compromised mailbox alone is not enough (the mail carries no link, id or key) | true |
| C4 | `attacker(AddrGate)`: a link holder does not learn the address (`E` is never served to the page) | true |
| C5 | `attacker(AddrRest)`: the server does not learn the address while nobody asks for a code | true |
| A1 | `Accepted(id, x) ==> Submitted(id, x)`: with a leaked link, an honest server accepts only submissions of the person who controls the address (compare M7 A1, which needs `∨ Leaked(id)`) | true |
| L1 | `attacker(AddrMal)`: the server learns the address when a code is requested (it receives `K_mail`) | false (documented limit, 18 §10.5) |
| S1 | sanity: the server checks `A` but not the code; link leaked → content | false (attack, as expected: the gate is server-enforced) |
| S2 | sanity: the address arrives with the code request instead of being sealed by the creator; the link holder names its own mailbox | false (attack, as expected: MC-4) |
| S3 | sanity: the link travels to the confirmed mailbox, which is compromised | false (attack, as expected: the link must use another channel, MC-15) |
| S4 | sanity: the server returns `E` with the code request (to show the address); link leaked → address | false (attack, as expected: MC-4) |
| S5 | sanity: request link at a server without the code check: a link holder submits | false (attack, as expected) |
| W1 | `weaksecret codeW`: a link holder facing the honest server cannot test code guesses offline | true |
| R1 | reachability: the honest recipient opens, the honest requester accepts | reachable |

Model-specific choices: codes are fresh names; their expiry, single use and the limits of MC-8 and MC-12 (5 wrong
codes per link, 10 codes per link, per owner and global caps) are not modelled because the symbolic model does not
count; W1 shows that guessing stays online, where MC-8 bounds it to 5 tries per link (5 × 10⁻⁶). The mailer's
per-address limits (MC-13) bound mail volume, not secrecy, and are tested in `server/internal/mailer`. Not modelled:
SMTP and its TLS (MC-14), the template (MC-11), the page itself (R10).

## M13 — vault- and org-log fork resolution (`m13-log-fork-resolution.pv`)

Protocol as in 03 FR-7/FR-8 and 05 §5.1 (part 1) and 03 FR-9 (part 2, OI-65). Part 1: client C holds its branch A of
a vault log in its copy (07 CS-16): at the fork point seq 1 the honest admin H revoked admin X, whose keys the server
holds. The server serves C a branch B with a bounded shape: an entry at seq 1 (signed by an admin after seq 0; a grant
gives its principal the TKs of the resolver's rotation), a `resolve-fork`, a `revoke` and a `rotate`. The honest
resolver H resolves once on whatever branch the server shows it and carries over only the reductions the user
confirms (attacker-chosen: the server may have withheld A's revoke from H, as in F3), then rotates with a fresh TK.
After switching, C adopts the TK of B's rotate from the envelope addressed to it. The client's knowledge of the
prefix principals (role after f − 1 and at A's head) is a private constructor, as in M3b. Org logs follow the same
rules with a quorum (QU-2, proved in M3a) instead of one admin. Part 2: device D switched its account log (FR-5); its
vault-log copy holds an own re-anchoring signed with the identity of the abandoned account branch and, on top of it,
an entry the attacker may obtain from the honest admin H2 (a revoke). The served log diverges at seq 1.

| ID | Query | Result |
|---|---|---|
| V1 | `Accept(m_fix, r, hb) ==> HonestResolve(r, hb)`: a client switches only to a resolution an admin authorised on both branches signed, and to the kept prefix that admin signed it on (convergence: every client that accepts it holds the same branch up to it) | true |
| V2 | `not Active(m_fix, X)`: no principal whose rights the abandoned branch reduced is active on the accepted branch at the rotation (no removal undone) | true |
| V3 | `AdoptTK(m_fix, t) && attacker(t)`: the TK a client adopts after the switch stays secret | true (secret) |
| D1 | `Drop(m_fix, k) ==> k = own abandoned identity`: an account switch drops only entries the own account signed on the abandoned account branch | true |
| S1 | sanity: without the carry-over check (iv) the revoked admin stays active and learns the TK (F3 analogue) | false (attack, as expected) |
| S2 | sanity: without the tail check (iii) a grant by the revoked admin on B stands and its principal learns the TK | false (attack, as expected) |
| S3 | sanity: a client that switches to any valid branch with a `resolve-fork` accepts one signed by the revoked admin, who also learns the TK | false (attack, as expected) |
| S4 | sanity: dropping the whole suffix after an own abandoned entry drops another admin's revoke | false (attack, as expected) |
| R1 | reachability: an honest resolution is adopted; the own suffix is dropped | reachable |

Not modelled: replay of the whole branches (the conditions are applied to the abstracted signers; the generic
validation of 03 §2 is M3a), quorums above one (M3a), several forks and resolutions in a row, heads (FR-10 drops
the head state of a switched vault; their rules are M5/M8), withholding of the resolution (denial of service,
FR-11).

The reduced right of X stands for any restriction of the abandoned branch: FR-8 (iii) and (iv) apply the same
conditions to a grant made temporary or shorter, an ended break-glass setup, a raised threshold, a tightened policy
key and a member or manager removed from a group (security review 2026-12). Until then the implementation compared
roles only, which this abstraction did not show: a server could drop such a restriction through a fork
(`TestRule_FR_LogForkRestrictions`). The model is unchanged; its properties hold for each kind of restriction with
X's right read as that restriction.
## M14 — transparency log of account logs (`m14-transparency.pv`)

Protocol as in 20 §2–§5. The server is the attacker together with a removed authority of account X: it builds any
tree, shows any leaves and heads, and can make account-log entries of X for any position (the fork of F1). An honest
witness keeps one state (its newest co-signed root) and co-signs a new root only when it recomputes it from that state
and a consistency proof (WI-2, WI-3); its co-signature carries the phase as its time (t0, t1). A client recomputes the
root of the leaves it is shown, requires the co-signature(s) of its configuration and refuses a view in which two
leaves name the same account and position (TL-3a); it then uses every entry of the view (event `Acc`). The owner of X
(log `[g, rm]`: the genesis, then the removal of a stolen authority) checks that its tag carries exactly its own
entries and that `rm` is logged (TL-4): `OwnLogged` in phase 0, `OwnerClean` in phase 1. A recovering device (phase
1) is shown a presented own log and a view with a fresh (t1) co-signature and accepts the presented log only if the
view's leaves of X are exactly it (TL-10). Two own devices without witnesses compare signed view heads (TL-6). In the
privacy scenario the server is honest and the attacker is the witness and the network: the server gives it heads and
consistency proofs; leaves go to clients over TLS. Runtime about 5 s.

| ID | Query | Result |
|---|---|---|
| T1 | `Acc(cM, t, s, e1) && Acc(cM, t, s, e2) ==> e1 = e2`: two clients (or two views of one) with one honest witness never use two entries at one position of an account log | true |
| T2 | `Acc(cM, X, s, e) && OwnerClean ==> e` is the owner's entry at `s`: whatever entry of X a client used, the owner's later clean scan proves it is the owner's | true |
| T3 | `RecoverOK(s, e) && OwnLogged ==> (s, e) = (seq1, rm)`: once the owner's removal was logged and witnessed, a recovering device with a fresh co-signature accepts neither a fork nor the older log without it | true |
| T4 | as T1 with two required witnesses, one of whose keys the server holds (k = 2) | true |
| T5 | `Acc(dG1, …) && Acc(dG2, …)` agree: an own device that checked the other's signed head against its view (TL-5a) uses no entry conflicting with the other's | true |
| T6 | `attacker(P)`, `attacker(H((l_tag, P)))`: a witness learns neither the account id nor its tag from heads and consistency proofs (TP4) | true (secret) |
| S1 | sanity: clients without witness and gossip (the server shows each its own tree) | false (attack, as expected: TL-8 limit without witnesses) |
| S2 | sanity: a witness that co-signs any root without a consistency proof | false (attack, as expected: WI-2) |
| S3 | sanity: clients with the honest witness but without the per-account check | false (attack, as expected: TL-3a) |
| S4 | sanity: a recovering device that accepts a stale co-signature (t0): the server shows it the witnessed head from before the removal | false (attack, as expected: the freshness of TL-10) |
| S5 | sanity: a witness API that serves leaves carrying the account id | false (attack, as expected: TL-12) |
| L1 | one required witness whose key the server holds (k = 1, colluding witness) | false (documented limit, 20 §6) |
| R1 | reachability: a client view, the owner's logged and clean scans, a recovery and the gossip check complete | reachable |

Model-specific choices: the RFC 9162 tree is a chain commitment `root_i = node(root_{i-1}, lh(leaf_i))` and a
consistency proof is the list of the new leaf hashes, from which the witness recomputes the new root; both are
injective commitments to the leaf sequence, and the soundness of an RFC 9162 consistency proof (the first `n` leaves of
the larger tree hash to the smaller root) is exactly what the chain gives (the algorithms themselves are tested in
`core/tlog` against a naive implementation and the RFC 6962 reference vectors). Sizes are implicit in the term
structure. Views have at most two leaves (the smallest that holds a conflict, and the owner's two entries); the
witness makes two steps in phase 0 and one in phase 1, a step may only refresh the time. The witness's inputs and
the gossiping device's input carry `[precise]`: each runs once with one state, and without the option ProVerif's
abstraction lets a non-replicated process run several times, which would model a witness with several states (the
lazy witness of S2). Phase 1 ends the clients of phase 0, so the owner's and the recovering device's phase-1 checks see
the witness state after every client view; real clients bound "later" by the 24-hour freshness of TL-10 and TL-9.
Not modelled: the key gate's use of the witnessed size (TL-8c, a client in the model uses only co-signed views), the
handover floor (TL-6a, the same comparison as T5), alarms and their persistence, conflicts after a fork resolution
(TL-7 baseline, the own tag's baseline and waiver of TL-7a), the server's own checks of co-signatures (TL-14: they protect its storage only).

C2SP checkpoints (20 §9, OI-303; specified, not implemented, so the model is unchanged): the core of M14 stays
valid, since witness co-signatures remain unforgeable signatures over (origin, size, root) and the log key belongs
to the attacker (the server), so a witness that also checks the log signature (WI-2 from §9) changes nothing for the
clients. To be added with the implementation: the origin as part of the co-signed term and of the witness's state,
clients that accept only the origin they compute (CP-1, CL-1), and a sanity scenario in which a client takes the
origin from the server, where a second witnessed tree under another origin must give the split view again. The
generation change with its continuity check (CL-1) and the confirmed forged generation (20 §9.8, a stated limit)
are not planned for the model.


## M15 — broker: OIDC token exchange (`m15-broker.pv`)

Protocol as in 22 §4 and §5: the honest platform G signs ID tokens `tok(iss, repository, ref, aud, jti, time)` for
every repository it runs, the attacker's included; the honest job of `RepoH` on `RefMain` sends its token for the
broker's audience over TLS (a session key encrypted to the broker) and receives a fresh credential; afterwards its
token leaks. The broker looks up the key pinned for the token's `iss`, verifies the signature, the audience, the time,
the policy role `R = (IssG, RepoH, RefMain)` and inserts the replay key atomically (a ProVerif `restriction` on
`Consume`: each token's signed content is consumed at most once, as BR-22's cache does). The attacker also runs an
issuer `IssA` of its own that the broker trusts for another role `RA` (repository `RepoA`), holds a token the job gave
another relying party, expired tokens of the job, and tokens of other branches of `RepoH`.

| ID | Query | Result |
|---|---|---|
| A1 | `Issued(iss, repo, ref, t, cred) ==> MintedB(iss, repo, ref, t)`: only the honest job's valid token for the broker's audience yields a credential of role R | true |
| A2 | `IssuedOnce(t, c1) && IssuedOnce(t, c2) ==> c1 = c2`: one token, one issuance, also when the token leaks after use | true |
| C1 | `attacker(SecretH)`: the honest job's credential stays secret (the job encrypts SecretH under it) | true (secret) |
| R1 | reachability: the honest job receives its credential | reachable |
| S1 | sanity: no audience check: the token the job gave another relying party | false (attack, as expected) |
| S2 | sanity: a role that trusts the issuer alone: a job in the attacker's own repository | false (attack, as expected) |
| S3 | sanity: no time check: an expired token | false (attack, as expected) |
| S4 | sanity: no replay cache: the leaked token yields a second credential | false (attack, as expected) |
| S5 | sanity: the key comes with the token (`jwk`, `jku`, `x5c`) | false (attack, as expected) |
| S6 | sanity: no ref check: a branch the policy does not trust | false (attack, as expected) |
| S7 | sanity: a role not bound to its issuer: the attacker's issuer names `RepoH` and `RefMain` | false (attack, as expected) |

Model-specific choices: one ideal signature stands for RS256 and ES256; the algorithm allow-list, the strict encoding
(BR-15, BR-16), the key-type match (BR-17) and the restart fence (BR-19) are implementation properties tested in Go.
Time is a tag (`Valid`, `Expired`). TLS is server-authenticated only; its records carry their direction. Claims are
exact values; the patterns of BR-14 are tested in Go. Not modelled: what the broker issues (Postgres users, SSH
certificates; their validity is checked against Postgres and `ssh-keygen` in tests), a compromised broker host (out of
scope by design, 22 §1.1), the JWKS fetch (pinned keys here; B18 in 22 §8).

## M16 — AI agents: approval per use (`m16-agent-approval.pv`)

Protocol as in 23 §3, §4: the agent identity holder (the proxy) signcrypts a request `(agent, request, handle, host,
window, purpose)` to the account identity under `ctx_req = (op, agent, request)`; a device of the account opens it
against the bundle the registration pinned for the agent id (record table), checks the handle and host against the
record, the human approves (dialog `s`), the server lists the request id again and the device re-opens and
re-checks that envelope and decides only if its request is the one shown (`H(request)` equal, AG-10), and the device signcrypts `(approve, val(handle), window, rules)` to the pinned bundle (the allow rules the registration wrote for that handle and host, AG-16, an opaque value) under
`ctx_dec = (op, agent, request, H(request))`; the proxy opens it against the account identity and the ctx of its
own pending request. The server is the network and also chooses every handle, host, window and purpose of the
proxy's requests (it plays the sandboxed agent process). Some registered agents are compromised (keys published).

| ID | Query | Result |
|---|---|---|
| Q1 | `inj-event(ProxyAccept(a, h, host, w, r)) ==> inj-event(HumanApprove(a, h, host, w, r))` | true |
| Q2 | `event(ProxyAccept(a, h, host, w, r)) ==> event(Allowed(a, h, host))` | true |
| Q3 | `attacker(val(h)) ==> event(HumanApprove(a, h, host, w, r)) && event(Compromised(a))` | true |
| Q4 | `event(HumanApprove(a, h, host, w, r)) ==> event(AgentRequest(a, h, host, w, r)) \|\| event(Compromised(a))` | true |
| Q5 | `event(DeviceRelease(s, a, h, host, w, r)) ==> event(HumanApproveIn(s, a, h, host, w, r))` | true |
| S1 | decision ctx without request and request_hash: an approval for one host is accepted for another request | false (attack, as expected) |
| S2 | the device takes the agent bundle from the server instead of the record's pin: the value leaks | false (attack, as expected) |
| S3 | the decision binds handle, host and window but not the request: one approval is accepted twice (the non-injective correspondence holds) | false (attack, as expected) |
| S4 | the proxy takes the signer's key from the server: the server forges an approval | false (attack, as expected) |
| S5 | the device decides the request listed at the decision without comparing it with the one shown: a compromised agent seals two requests under one id and the other one is released in the dialog | false (attack, as expected) |
| Q6 | `event(ProxyRules(a, h, host, rl, r)) ==> event(AllowedRules(a, h, host, rl))`: the proxy enforces the rules the human wrote (PX-13) | true |
| S6 | the proxy takes the rules from its own unsigned input instead of the decision | false (attack, as expected) |
| R1 | reachability: an honest approval is accepted | reachable |

Model-specific choices: the human approves every request the device shows (strongest for the attacker); denials,
the created-time check (AG-9), identity rotation (AG-14) and the window's end on the proxy's clock (PX-7) are not
modelled; the window is a value bound in request and decision. The vault item that carries the record is
authenticated by 04 and M8 and modelled as a private table filled by the registration. One value per handle
(`val(h)`, a private function) across agents makes Q3 the strong statement "no agent learns a handle's value unless a
human approved it to a compromised agent". The allow-listed host is honest (limit L2).

## M18 — AI agents: broker tokens (`m18-agent-broker.pv`)

Protocol as in 23 AG-17…AG-19 and 22 BR-39…BR-42, on top of M16's request and decision: for a secret with a broker
the device seals `Grant = (agent, request, broker, agent bundle, role, handle, host, window)` from the account
identity to the broker bundle the record pins under `ctx_grant = (op, agent, request, broker)` and puts the envelope
into the decision (sealed to the pinned agent bundle under M16's `ctx_dec`). The agent opens the decision, reads the
grant's header without opening it (sender the identity, ctx `ctx_grant` of its own request with some broker id,
recipient kid) and posts `(agent, request, grant)` to the broker. The broker opens the grant against the identity
and `ctx_grant` with the posted ids and its own id, requires the grant to name them, inserts the request id into its
replay cache, mints a fresh token and seals `(token, window)` to the grant's agent bundle under
`ctx_token = (op, agent, request, broker)`; it answers `(broker bundle, token envelope)`. The agent requires the
bundle's kid to be the grant's recipient kid and opens the token against that bundle and `ctx_token`.

The attacker is the server and the network between agent and broker (the HTTPS connection of AG-19 is not modelled:
every post and answer can be read, replayed and changed). It plays the agent process (handle, host, window),
registers agent and broker machines of its own with any bundle (a copy of an honest broker's bundle included: MK-2
compares a fingerprint and proves no possession), and holds the keys of compromised agents. The human pins any of
these in records (agents, and per secret a broker and a role). Honest brokers (any number, fresh ids) and the
account identity keep their keys.

| ID | Query | Result |
|---|---|---|
| A1 | `inj-event(BrokerMint(b, a, r, role, tok)) ==> inj-event(HumanApproveBroker(a, r, role, b))`: the honest broker mints only for a grant a human approved for exactly that agent, request, role and broker, once | true |
| A2 | `event(AgentUsesToken(a, r, tok)) ==> (event(BrokerMint(b, a, r, role, tok)) && event(HumanApproveBroker(a, r, role, b))) \|\| (event(HumanApproveBroker(a, r, role, b)) && event(BadBroker(b)))`: the agent uses only a token the broker the human approved for that request minted for it (or anything, if the human pinned an attacker's broker) | true |
| C1 | `event(BrokerMint(b, a, r, role, tok)) && attacker(tok) ==> event(Compromised(a))`: a token minted for an honest agent stays secret | true |
| R1 | reachability: an honest agent uses a token | reachable |
| S1 | the broker keeps no replay entry: one grant redeemed twice (the non-injective correspondence holds) | false (attack, as expected) |
| S2 | the grant names no agent bundle and the broker seals the token to a bundle from the posted body: the attacker replaces it and receives the token | false (attack, as expected) |
| S3 | `ctx_token` without the request: the token of one approved request of the agent is delivered as the answer to another | false (attack, as expected) |
| S4 | the agent does not compare the answer's bundle with the grant's recipient kid: the attacker seals a token of its own | false (attack, as expected) |
| S5 | the broker takes the broker id from the grant's ctx instead of its own: the attacker registers a machine with a copy of B's bundle, the human pins it for a secret, and the grant addressed to that machine id is redeemed at B under B's role of that name | false (attack, as expected) |

Model-specific choices: the device approves every request it can open against the pinned agent bundle (the
request binding of `request_hash`, the re-listing of AG-10, allow rules and denials are M16's); `approver` as an
active device authority is abstracted to "signed by the identity"; mode, `at`, `until`, the clocks of BR-40 and
AG-19, the rate limit and the role lookup in the policy (BR-41) and padding are not modelled; the replay cache is
an atomic test-and-insert of the request id per broker (a restriction on `Consume`, as M15). The token is a fresh
name; the adapters and the services (BR-42, BR-43) are not modelled. S5 needs a second machine id with the same
bundle; without such a registration a grant for another broker id is sealed to another key and cannot be opened.
Each sanity variant has its own events; the variant brokers seal under their own token op labels and the S2 variant
has its own request, decision and grant labels, so the main agent and broker never accept a variant's token or
grant.

## M18b — AI agents: SSH certificates (`m18b-agent-ssh.pv`)

Protocol as in 23 AG-20…AG-22 and 22 BR-42 (`ssh`), on top of M18: the agent side generates a fresh SSH key pair per
request and puts the public key into the request; the device approves `(agent, request, key, broker, role)` and
copies the key into the grant; the broker opens the grant (posted agent and request ids, its own id; one replay entry
per request), certifies the grant's key with its CA as `sign(CA, (key, role, serial))` with a fresh serial and seals
the certificate as the token; the agent side requires the certificate to be for its own key and then answers login
challenges of any server with `(certificate, sign(key, challenge))`. `sshd` trusts the honest broker's CA and accepts a
login with a certificate of that CA and a signature of the certified key on its fresh challenge.

The attacker is M18's (the server and the network between agent, broker and `sshd`; agent and broker machines with
any bundle; compromised agents' keys; pins chosen by the human for what it registered) and may make honest agents
sign any challenge. Honest brokers' machine and CA keys and the identity stay secret.

| ID | Query | Result |
|---|---|---|
| K1 | `inj-event(BrokerCertifies(b, a, r, k, role)) ==> inj-event(HumanApproveSSH(a, r, k, b, role))`: the honest broker certifies only the key of a request a human approved, for that agent, request, broker and role, once | true |
| K2 | `event(SSHLogin(k, role)) ==> event(HumanApproveSSH(a, r, k, b, role))`: a login with a certificate of the honest CA uses a key some human approved for that role | true |
| K3 | `event(SSHKeyOf(a, kp)) && attacker(kp) ==> event(Compromised(a))`: the SSH key of an honest agent stays secret | true |
| R2 | reachability: an honest agent holds a certificate for its own key | reachable |
| R3 | reachability: `sshd` accepts a login | reachable |
| S6 | the broker certifies a key from the posted body instead of the grant's: the attacker replaces it in the honest agent's post | false (attack, as expected) |

Model-specific choices: validity times, critical options, extensions and the host keys of the token are not
modelled (the agent's restriction to the role's host keys, 23 PX-16, is a local policy check of `core/sshagent`,
tested in Go and with OpenSSH); window, handle, purpose, mode and the request binding of AG-10 (M16) are not
repeated. The S6 broker uses its own certificate label, token op and replay entries, so `sshd` and the main agent
never accept its certificates.

## Findings

### F1 (M4): a removed authority plus the server can fork or roll back a fresh client — fixed in draft 1

Found on draft 0 (L1, L2): after D2 (a stolen phone) has been removed and AK rotated, the thief gives D2's keys to the
server. A new device that unlocks with the PRF passkey and has no stored head is shown a log in which D2 is still
active (a forked `rotate` signed by D2, or the state before the rotation) and accepts an attacker-chosen AK (or AK0).
Everything entered on that device would then be readable by the attacker. Paired devices are not affected (the head
comes authenticated by `mac_c`).

Draft 1 fix (05 §3.1, 07 §4 UC-1…UC-4, AL-12, AK-3, AB-1…AB-3): devices that joined without pairing start
unconfirmed and read-only; a device the user holds confirms their head over a code-authenticated channel; AK
envelopes name their entry. **C1 and C2 prove the fix:** a confirmed fresh client acts only with the genuine AK1, on
the genuine log. **L1/L2 remain false by design** and state the residual limit: an unconfirmed client holds the
attacker's AK (it must not act, UC-2), and in full-loss recovery with no other device only CF-5 (the user inspects the
history) is available, which the symbolic model cannot credit. Further mitigation is CF-6 (`largeBlob`) and the
phase-4 witnesses.

### F2 (M4): the bind tag bound only the genesis *kid* — fixed in draft 1

Found on the first draft-1 model: ProVerif's L1 trace did not fork the real log but **fabricated a new genesis entry**
with the genuine genesis kid. Every authority ever active held `AK0`, and the identity-0 seed is stored as
`Wrap(AK0, …)` (ID-K1), so a removed authority can sign new genesis entries as identity 0. The bind tag then covered
`{account, genesis kid, authority, kind}` and verified on the fabricated log, so a fresh client could be shown an
arbitrary history (any authority list, names, removals) — which matters for CF-5, where the user judges that history.

Fix adopted in the spec (02 §3.4, AB-2, AB-3, CF-5): `bind` covers the genesis **entry hash**, and fresh clients
enforce AL-2. **B1 proves it:** a fresh client never accepts a fabricated genesis entry. What remains (L1, L2) are
histories that extend the genuine genesis: a rollback, or a fork signed by an authority that was active at the fork
point and was removed later. Head confirmation (C1, C2) closes this; full-loss recovery without another device keeps
it as the residual limit stated in AB-3 and CF-5.

### F3 (M3b): a fork resolution can undo a removal made after the fork point — open, fix proposed

Found on draft 1 (FR-5 as amended after the security review; the implementation `logs.AccountLog.Resolve` /
`checkResolution` and `account.Device.AcceptResolution` / `Saved.Distrust` behaves the same way). FR-5 compares the
candidate B with the client's branch A only **up to the resolve-fork** (no entry signed by an authority removed in A)
and only for **removals of A-active authorities**; distrust only stops the client from **sealing** an AK to the
removed kid. Nothing requires B to remove what A removed.

Trace (ProVerif, FR2–FR5 in `m_draft`): the owner's device D appends a harmless entry `a1` at seq f and then removes
the stolen phone XD and the used code XR and rotates (`a2`). The server withholds `a1`, `a2` from the owner's second
device Y, which appends its own harmless entry `b1` at seq f (e.g. adds a passkey). The fork is a hard stop on both
devices, so the user must resolve somewhere. On Y the two entries at f both look like the user's own; the user keeps
Y's branch and resolves with the honest recovery code RC. 05 §5 step 4 pre-selects only the signers of the abandoned
entries (D, which the user deselects), not the authorities **removed** on the abandoned branch, so XD and XR stay
active on B. On D the user then accepts the resolution they just made. FR-5 holds: the resolver RC is active at A's
head and at f − 1, `b1` is signed by Y, no A-active authority is removed. Then:

1. **No forged entry needed (FR4h):** Y's `rotate` seals the new AK to every authority active on B (AL-6), including
   XD and XR; D adopts that AK. Everything D writes afterwards is readable by the removed authorities.
2. **Forged tail (FR2, FR4):** after RC's resolve-fork the server serves D a different tail: a `remove-authority` of a
   non-A-active authority signed by XD, then a `rotate` signed by XD with an attacker identity and an attacker AK. FR-5
   does not look at entries after the resolve-fork except A-active removals, so D accepts the attacker identity and AK.
3. **After the switch (FR5):** XD is active in D's copy, signs `add-authority` of an attacker device in an ordinary
   sync, and D's next rotation seals its AK to that device; distrust only filters XD's own kid.

So the claim of FR-5 ("the removed authority stays removed") holds only if the user never keeps, on another device, a
branch in which the removal did not happen — a choice the server can provoke by forking around an innocuous entry.

**Proposed fix (proved as `m_fix`, FR1–FR5 true, honest resolution still accepted):**
- 03 FR-5, two more conditions on B: (v) no entry of B **from f to its head** (not only up to the resolve-fork) is
  signed by an authority whose kid A lists as removed; (vi) no authority whose kid A lists as removed is active on B
  at the first `rotate` after the resolve-fork or later (the resolution carries A's removals over). Distrust then also
  applies to validation: after the switch, an entry signed by a distrusted kid is refused and an AK delivered by one
  is not adopted (defence in depth against re-added kids, AL-2 forbids only active kids).
- 05 §5 step 4: before the `rotate`, the resolving device appends `remove-authority` for every authority removed on
  the abandoned branch as served to it (it must fetch and validate that branch), in addition to the signers of the
  abandoned entries.
- Residual: if the server also withholds the abandoned branch's removal from the resolving device, that device's
  rotation seals to the removed authority — it is then a device that missed a rotation (00 known limits, F1, G7
  conditional). Clients on the abandoned branch refuse that resolution under (vi), so they stay stopped and the user
  must resolve from a device on the branch that has the removal (availability only for them).
- Regression tests to add in `core/logs` / `testing/harness`: an honest resolution by an A-active recovery authority on
  a branch that keeps an authority removed in A is refused; a branch whose tail after the resolve-fork is signed by an
  authority removed in A is refused; after an accepted resolution an entry signed by a distrusted kid is refused.

### Remarks (no flaw)

- M2 shows that the signature in SC and `tk_commit` are both needed: S1 (no signature) allows injection, S2 (no
  `tk_commit`) allows equivocation by a malicious admin. With an authenticated, fork-free log `tk_commit` alone would
  also authenticate TK for honest vaults (the server cannot match a commit without knowing TK); the signature is still
  needed for recipient binding (Q3) and for objects without a commit (not run as a separate query).
- M2 S3 shows the value of naming the recipient in the signed message; in addition the vault log's `grant` entry
  names the principal, so log validation (M3) is a second barrier.
- M1 S2 shows that N's upload MAC is what protects AK; E's MAC (S1) is what protects N from a fake account.
- M3a S1/S2 show that distinct signers (QU-2) and `base` in the proposal (QU-1) are both needed; QU-3 (unique ids)
  alone does not stop the replay of an approval that was never appended at its position.
- M5 S1 shows that the epoch must be bound in the TK envelope's ctx **and** the writer must use only its newest
  epoch (VL-8): otherwise the server replays the old grant and the removed member reads new items.

## Not modelled (argued or tested elsewhere)

- **Commitment of CAEAD** (A2, UtC transform): argued from Bellare–Hoang; the symbolic model treats encryption as
  perfectly binding anyway.
- **Timing**, side channels, rate limiting of recovery-wrap downloads.
- **Rollback and fork detection** (G6) beyond what M4 and M3b state: high-water marks are modelled only as "the client
  stored the head" (M4) or "the client's copy is branch A" (M3b); gossip (07 §7), detection by comparing heads, and
  fork resolution beyond the bounded shapes of M3b/M3c (several resolve-forks, nested forks) are tested in the
  harness. Fork resolution for org and vault logs is M13 within its bounded shape (one fork, one resolution, one
  admin per decision); quorums, several resolutions in a row and the head chains are tested in `core/logs`,
  `core/sync` and the harness.
- **Races between honest clients** (04 SY-10, 05 RV-9): a statement about interleavings and liveness, not about an
  attacker. A throw-away model outside the repository computed it (docs/entwurf-kopfbindung.md 9.1); the simulation of the harness (spec/harness.md) runs the real engine
  against the memserver, whose decisions are those of the database (`testing/harness/headcases`).
- **CBOR parsing** and canonicality (A12, strict decoding): assumed injective; tested by fuzzing and the differential
  CBOR test.
- **Strict Ed25519 verification**, small-order keys (A5), ML-DSA details: implementation tests (Wycheproof).
- **Computational soundness** of the hybrid KEM/signature combiners; low-entropy secrets (not used: all codes have 130
  bits).
- **Unbounded log validation**: M3a checks two entries after a validated prefix (chain, quorum, threshold change);
  longer chains, LV-6's exact signer set, QU-4/QU-5 and SR-2 signer resolution across account logs are argued from
  the per-entry rule and tested in the harness (`TestRule_*` for 03).
- **Human factors**: the user typing the pairing code into the wrong device, a social-engineered attacker device in
  pairing, names shown during pairing.
- **Availability** (the server can always refuse service).

## Done: fork resolution by a removed authority (phase-1 security review)

Found by review, not by a model, and fixed in the implementation (03 FR-5 as amended, `logs.AccountLog.Resolve`,
regression tests `TestResolveForkUndoesRemoval`, `TestResolveForkRemovedDevice` in `core/logs` and
`TestRule_FR_ResolveForkRemovedAuthority` in `testing/harness`): before the fix a client switched branches on its own
whenever a served branch carried a `resolve-fork` that abandoned its entry, checked only on the candidate branch.

- **M3 (done, formerly TODO):** M3b models two branches, `resolve-fork` and FR-5 evaluated against the client's own
  branch; M3c reproduces both attacks of the review against the old rules. With draft-1 FR-5 a removed authority and
  the server alone never get a resolution accepted (FR1 true), but an honest resolution on another device can keep the
  removed authority active, which M3b found as **F3**; the proposed fix is proved (all M3b queries true in `m_fix`).
- **M4 (done, formerly TODO):** the capability "removed authority + server present a resolving branch" and the AK
  delivery after an explicit resolution are modelled in M3b (FR4, FR5), not in `m4-authorities-recovery.pv`, which is
  unchanged: D never seals to the distrusted kid itself, but under draft-1 FR-5 it adopts an AK the removed authority
  knows and seals to devices the removed authority adds after the switch (F3); with the fix neither happens.

## M10 — browser extension pairing and sessions (`m10-browser-pairing.pv`)

Protocol as in 14 §3, §4: E commits to its X25519 key and nonce, A answers with its key and nonce, E reveals; the
transcript `th` binds the caller, both keys, both nonces and the commitment; the user types `code_e` (shown by E)
into A's dialog and, after a match, `code_a` (shown by A) into E; `K_pair = kpair(dh, th)`. Sessions derive keys
from `K_pair` and both fresh nonces and carry two requests whose counter is in the AEAD's associated data. The
attacker is the host, the socket and every process of the user that talks to them: it starts pairings and sessions
with A under any caller, answers E in place of A, relays, replays, reorders and drops. The user is two private
channels per direction (screen → keyboard, appscreen → extkeyboard), shared by all sessions (the user types whatever
code is shown into whatever dialog is open). Codes are free constructors of `th`: symbolically a code matches only
the same transcript; the 10⁻⁸ bound for a different transcript follows from the commitment (Vaudenay 2005) and is
argued in 14 §3. Runtime under 10 s.

| ID | Query | Result |
|---|---|---|
| P1 | `APaired(cl, id, K) ==> EDerived(cl, K)`: the app stores only a pairing an honest extension of the same caller derived with the same key | true |
| P2 | `EPaired(cl, id, K) ==> APaired(cl, id, K)`: the extension completes only a pairing the app stored | true |
| C1 | `attacker(PW)`: what the app releases in a session stays secret | true |
| C2 | `attacker(SPW)`: a password the extension saves through the app stays secret | true |
| A1 | `inj-event(AAccepted(K, ne, na, n, r)) ==> inj-event(ESent(K, ne, na, n, r))`: no replay into another session, no reordering or repetition within one | true |
| A2 | `EGot(K, ne, na, n, x) ==> ASent(K, ne, na, n, x)`: answers come from the app | true |
| S1 | sanity: the app pairs on a click without a typed code; the attacker pairs and gets the secret | false (attack, as expected) |
| S2 | sanity: session keys without the app's fresh nonce: a recorded request is accepted twice | false (attack, as expected) |
| S3 | sanity: no counter in the associated data: request 1 accepted as request 2 | false (attack, as expected) |
| S4 | sanity: the caller not in the transcript: the attacker changes the caller of a pairing | false (attack, as expected) |
| S5 | sanity (finding F4): the extension completes on `pair-done` alone; a squatter pairs with it and receives a saved password | false (attack, as expected) |
| R1 | reachability: the extension pairs and receives the released secret | reachable |

Not modelled: the lock, rate limits, timeouts, the three tries per code and the order rules of the outer messages;
they bound what a peer can try but are not needed for the properties above.

## M17 — anchoring after a rotation and the release of an account that cannot anchor (`m17-anchor-release.pv`)

Before OI-272 no model covered AN-1 in org and vault logs: M3a abstracts signer resolution away, M4 covers only the
account log, M9 the trustee case of EA-30. AN-4 adds an entry effect (an `anchor` clears other accounts'
obligations), so it got a model of its own. Setting: a verifier V that has seen every rotation; owner O (honest,
not rotated); member A, which signed objects with identity A0 while it was owner, then set its own role to member
and rotated to A1 (A0 is a removed authority, and the attacker holds A1 as well: a demoted account trying to abuse
the path); admin C with superseded C0 (leaked) and current C1 (honest; its client anchors only over a log whose
last entry, if signed by C0, is one C made before its rotation, AN-2). In mode `m_admin` the attacker also holds an
admin M. Shapes: V1 = an object `x` of A0, then `anchor {release: [A]}`, then optionally C1's anchor; V2 = an object
`y` of C0, then C1's anchor or a release naming C. Honest O and C (with C0, before its rotation) release A after
being shown `x` (events `ODecide`, `CDecide`).

| ID | Query | Result |
|---|---|---|
| R1 | `VUse(m_fix, x) ==> ASigned(x) ∨ ODecide(x) ∨ CDecide(x)`: V uses the state after an object signed with A's superseded identity only if A signed it or an honest owner or admin released A, although the server holds A0, A1 and C0 | true |
| R2 | `VUse2(m_fix, y) ==> CSigned(y)`: an object of an admin's superseded identity is used only after its own anchor (C's AN-2 check), even with a malicious admin M that signs releases | true |
| L1 | documented limit (`m_admin`): a malicious admin releases A's forged objects; it could remove A as well (a member, no quorum), so this is the existing trust in admins | false (as expected) |
| S1 | sanity (`m_nosr4`): without SR-4 on the release, the demoted A releases itself with A1 | false (attack) |
| S2 | sanity (`m_nopass`): without the pass-through of AN-1, a release by C's removed authority (C0) clears at once | false (attack) |
| S3 | sanity (`m_anyname`, V2): without the role check of AN-4, M releases the admin C and C0's forged object is used | false (attack) |
| — | reachability: an honest release; C0's genuine release followed by C1's anchor; C's own anchor | `not event(...)` false, as expected |

Model-specific choices: the roles are fixed by the shapes (A rightless after its object, C and O anchoring); the
account logs are abstracted to V's knowledge which identity is current and which superseded; the release changes no
role, so its only effect is that the waiting object becomes usable. The quorum of a release is not modelled: it is
not a quorum type (AN-4 (iii)), and every released object passed QU-2 when it was appended (M3a). The model runs the same
roles on two logs, an org log and a vault log; in the vault log the release carries a head the server chose (03 §5.1,
specified, not implemented). The results are the same for both: the field changes nothing for the entries of the log.
Which heads such a release makes usable is M20.

## M19 — recovery after both signature schemes broke (`m19-crypto-recovery.pv`)

OI-283 (7). Worst case 28 W-S: Ed25519 and ML-DSA-65 are both broken, KEM, AEAD, HKDF and HMAC hold, and the
signature of generation g+1 holds. At the break the attacker receives every generation-g **signing** key: device
keys, identity keys and the signing halves derived from the passkey and recovery secrets (universal forgery), but
no KEM key, no secret and no `K_bind`. Setting: an account log genesis → `g0` (adds D2, passkey P, recovery set R,
`bind` with `at`), and the devices D1 and D2 installed the advisory at that head (HWM `h0`, CM-14); the break comes
after it. Beyond `h0`: D1 rekeys itself and the user confirms it on D2 with a code over the entry hash (step 2),
then D1 rotates with its g+1 key and a g+1 identity and seals the new AK1 to D2; P is rekeyed with one assertion and
a fresh `bind` over its `at` (step 3); D1 adds a new g+1 recovery set R' with a `bind` over its `at` and seals AK0
to it (steps 3, 4). A fresh client holding only the codes of R' sees a log the server chooses (genesis, one entry,
the record). Peers: admin A delivers a vault's g+1 TK to member B's current identity, B accepts one from A's; the
current identities come from logs the server can forge beyond the peer's HWM, and the users compare the identity
number (CM-18) over an out-of-band channel.

| ID | Query | Result |
|---|---|---|
| W1 | `attacker(AK0)`: the AK at the freeze stays secret after W-S (past confidentiality holds, the KEM holds) | true |
| W2 | `attacker(AK1)`: the AK of the g+1 rotation stays secret | true |
| F1 | `attacker(akd2(m_fix))`: an envelope D2 writes beyond its HWM reaches only genuine key holders | true |
| F2 | `D2Accept(m_fix, e) ==> HonestEntry(e)`: a frozen device accepts an entry beyond its HWM that adds or rekeys a key holder only if an honest device wrote it (user confirmation, or for a passkey `bind` **and** PK-4 on the g+1 bundle) | true |
| F3 | `D2AcceptRotate(r) ==> HonestEntry(r)`: a rotation signed by a g+1 key whose rekey D2 confirmed is genuine, without a further confirmation | true |
| F4 | `D2AcceptAK(ak) ==> CurrentAK(ak)`: D2 accepts only the genuine AK of that rotation | true |
| B1 | `FreshTrust(m_fix, m) ==> HonestEntry(m)`: a fresh client with a post-freeze code set trusts only the genuine history up to the record's `at`, although every signature in it can be forged | true |
| B2 | `FreshAcceptAK(m_fix, ak) ==> CurrentAK(ak)`: and only the genuine AK of the epoch at `at` | true |
| P1 | `attacker(tka(m_fix))`: after comparing identity numbers, A's g+1 TK reaches only B | true |
| P2 | `BAccept(m_fix, tk) ==> AGrant(m_fix, tk)`: B accepts only the TK the genuine A granted | true |
| S1 | sanity (`m_nofreeze`): D2 accepts entries beyond its HWM when the old (forgeable) and the new signature verify; the attacker rekeys D1 or adds a device of its own and receives D2's next AK | false (attack) |
| S2 | sanity (`m_bindonly`): D2 checks the passkey rekey by its `bind` alone; the attacker copies the honest record's `bind` into a rekey of P to its own bundle at the same position (`bind` covers account, genesis, id, kind and `at`, not the bundle) and receives the AK | false (attack) |
| S3 | sanity (`m_noat`): `bind` without `at`; the attacker inserts a forged rotation with its own AK commitment before the copied record, and the fresh client trusts that history and the attacker's AK | false (attack) |
| S4 | sanity (`m_beyond`): the fresh client also follows an entry after the record (not covered by `bind`) and accepts the attacker's AK | false (attack) |
| L1 | documented limit (`m_old`): with only codes from before the freeze (`bind` at the genesis) a fresh client cannot tell a forged history after `at` from the real one (28 W-S step 4, 00 CF-5) | false (as expected) |
| S5 | sanity (`m_nocmp`): peers trust the identity in each other's log; the server forges a rotation to its own g+1 identity, receives A's TK and makes B accept its TK | false (attack) |
| S6 | sanity (`m_genesis`): peers compare the regular safety number over the genesis kids (ID-1: never change), which matches whatever current identity the server shows; same attacks as S5 | false (attack) |
| — | reachability: D2 accepts the AK of D1's g+1 rotation; D2 takes the passkey path; the fresh client accepts AK0; B accepts A's TK | `not event(...)` false, as expected |

Model-specific choices: the honest devices' state at the freeze is given directly (as in M4); entries forged
before a client froze, and history a writer had accepted before the freeze, are the stated "Remains" of W-S and are
not modelled. Each honest post-freeze entry extends `h0` directly; the order of the steps of CM-6 does not matter
for these properties, each of which is checked per entry. The fresh client checks no signature: every authority it
could check was introduced by a generation-g signature or a rekey authorised by one, so the attacker can produce
every such signature. The identity and safety numbers are `H` over a label and two kids (01 §11 without the digit
encoding); the human comparison is a pair of private channels. Not modelled: `resolve-fork` only by a g+1 recovery
authority (CM-15; fork resolution is M3b/M13), the advisory's own authenticity (16 §10) and vault-log entries other
than the TK delivery (a forged `grant` or `rotate` there is the peers' case).

## M20 — vault-log entries that name the last valid head (`m20-head-binding.pv`)

OI-308. The model was written before the code (`core/logs/barrier.go`, `core/items/barrier.go`, `core/sync/bind.go`). No other
model covers
the link between the vault log and the head chain: M5 folds write rights into "signed by W", M13 and M17 have no heads.
Setting: one shared vault with a validated prefix that ends at position 0, then one entry `E` at position 1 that names the
end `(s, K)` of the head chain (a barrier): a `revoke` of the writer R, or a release (`anchor {release}`) of the former
writer C. The attacker is the server and holds R's key, the superseded identities C0 and A0 (A0 of the honest admin A),
and in mode `m_admin` the key of an admin M. The honest writer W signs a head wherever the server says the chain ends,
also for position 0 after `E` exists (HD-9). A verifies the chain it is served (HD-12) and signs barriers with A0 before
its rotation and with A1 after it; its client anchors a barrier of A0 only if it made it (AN-2). Shapes: A is shown zero to
two heads, a verifier zero to three, for position 0 or 1.

| ID | Query | Result |
|---|---|---|
| Z1, Z4 | `VTake(m_fix, E, h) ==> ASaw(E, h)`: a verifier that holds `E` accepts a head `h` for a position before `E` only if A had verified `h` before it signed `E`, for a removal and for a release | true |
| Z2 | `VAt(m_fix, E, n, h) ∧ VAt(m_fix, E, n, h') ==> h = h'`: all verifiers with `E` hold the same heads for position 0 up to `s` | true |
| Z3 | `VShort(m_fix, E)`: no verifier with `E` accepts a chain that does not contain `K` | true (never) |
| S1 | sanity (`m_noa`): without rule a, R appends a head for position 0 after `K` | false (attack) |
| S2 | sanity (`m_nob`): without rule b, another head stands at `s`; breaks Z1, Z2 and Z3 | false (attack) |
| S3 | sanity (`m_noc`): without rule c, a verifier accepts a chain that ends before `s` | false (attack) |
| S4 | sanity (`m_null`): `null` also means "the signer knows no heads" and binds nothing | false (attack) |
| S5 | sanity (`m_nohead`): `E` without `head`, the state of today without a closing head | false (attack) |
| S6 | sanity (`m_super`): a barrier signed with a superseded identity counts at once, without its signer's anchor | false (attack) |
| L1 | documented limit: a verifier that is not shown `E` accepts R's heads (G7, HD-9) | false (as expected) |
| L2 | documented limit (`m_admin`): a malicious admin names a head of its choice | false (as expected) |
| — | reachability: a head for position 1 after a barrier with `s = 1`; a waiting head of C0 made usable by a release; a barrier of A0 through A1's anchor | `not event(...)` false, as expected |

Not covered, and where it is argued or tested instead:

- **One barrier.** Several barriers, VL-11 (`head.seq` never decreases), VL-12 (entries without `head`), a second admin and
  forks of the log with `resolve-fork` are outside the model. The throw-away model computed them exhaustively within small
  bounds (docs/entwurf-kopfbindung.md 9.1); that is a search, not a proof.
- **Fresh verifiers.** Each verifier judges a whole chain once. The check of a new barrier against an accepted head and
  keeping the log's mark after a contradiction (HD-11, 07 CS-10) are state across runs and not modelled.
- **SY-10 and all liveness**: an honest server does not occur; the model says nothing about whether honest clients stop.
- **Heads are abstract**: item triples, blobs, keys and epochs are left out (M5, M8). The order of AN-1 is reduced to "A1 has
  anchored" and a release to one named account; that a released head counts only when it is at most `K` is part of Z1.
- Positions and numbers are constants (0 and 1; 0 to 2), so longer chains rest on the per-head form of the rules.
