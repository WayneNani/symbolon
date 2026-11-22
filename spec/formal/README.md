# Formal models

Tool: **ProVerif** (symbolic Dolev-Yao model; automatic proofs of secrecy and authentication for an unbounded
number of sessions). **Tamarin** remains the fallback for the parts that need unbounded mutable state (M3, M5) if
ProVerif does not terminate.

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
vacuous) or **documented limits**. ProVerif 2.05; the three models together run in about 2.5 min (M4 ≈ 2 min, M1 and
M2 about 1 s each). The models follow spec draft 1.

## Status

| Model | Protocol | File | Status |
|---|---|---|---|
| M1 | Device pairing (05 §3, PR-1…PR-4) | `m1-pairing.pv` | done, all properties proved |
| M2 | Signcryption and grant (A8, H4) | `m2-signcryption.pv` | done, all properties proved |
| M3 | Log validation incl. quorum (03) | – | planned (before AP 2.5): a grant is accepted only if a sequence of authorised entries leads to it; quorum entries need t distinct admins |
| M4 | Authorities, recovery codes, AK rotation, head confirmation (C1, 05 §3.1, 07 §4) | `m4-authorities-recovery.pv` | done; F1 fix (head confirmation) and F2 fix (bind over genesis entry hash) proved; L1/L2 kept as the residual full-loss limit |
| M5 | Removal and epochs (05 §7) | – | planned (before AP 2.5): removed member does not learn TK of later epochs (G7) |
| M6 | External share link (05 §11) | – | planned (before AP 2.7): secrecy without `K_link`; with password, link alone insufficient |
| M7 | Request link (05 §12) | – | planned (before request links): secrecy given the fragment-pinned key; explicit non-property: sender authenticity |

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
| Signed logs (03) | M2: private tables filled only by validated log entries; M4: explicit entries and signatures, bounded length | log validation itself is M3's job; see each model. |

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
  of authority and identity kids beyond the fresh client's checks on the genesis device and D2's slot, fork resolution (05 §5), recovery with the code itself as acting authority.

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

### Remarks (no flaw)

- M2 shows that the signature in SC and `tk_commit` are both needed: S1 (no signature) allows injection, S2 (no
  `tk_commit`) allows equivocation by a malicious admin. With an authenticated, fork-free log `tk_commit` alone would
  also authenticate TK for honest vaults (the server cannot match a commit without knowing TK); the signature is still
  needed for recipient binding (Q3) and for objects without a commit (not run as a separate query).
- M2 S3 shows the value of naming the recipient in the signed message; in addition the vault log's `grant` entry
  names the principal, so log validation (M3) is a second barrier.
- M1 S2 shows that N's upload MAC is what protects AK; E's MAC (S1) is what protects N from a fake account.

## Not modelled (argued or tested elsewhere)

- **Commitment of CAEAD** (A2, UtC transform): argued from Bellare–Hoang; the symbolic model treats encryption as
  perfectly binding anyway.
- **Timing**, side channels, rate limiting of recovery-wrap downloads.
- **Rollback and fork detection** (G6) beyond what M4 states: high-water marks are modelled only as "the client stored
  the head"; gossip (07 §7), fork resolution (05 §5) and detection by comparing heads are tested in the harness.
- **CBOR parsing** and canonicality (A12, strict decoding): assumed injective; tested by fuzzing and the differential
  CBOR test.
- **Strict Ed25519 verification**, small-order keys (A5), ML-DSA details: implementation tests (Wycheproof).
- **Computational soundness** of the hybrid KEM/signature combiners; low-entropy secrets (not used: all codes have 130
  bits).
- **Full log validation** with unbounded chains, quorum and role changes: M3. **Vault epochs and removal**: M5.
- **Human factors**: the user typing the pairing code into the wrong device, a social-engineered attacker device in
  pairing, names shown during pairing.
- **Availability** (the server can always refuse service).

## TODO: fork resolution by a removed authority (phase-1 security review)

Found by review, not by a model, and fixed in the implementation (03 FR-5 as amended, `logs.AccountLog.Resolve`,
regression tests `TestResolveForkUndoesRemoval`, `TestResolveForkRemovedDevice` in `core/logs` and
`TestRule_FR_ResolveForkRemovedAuthority` in `testing/harness`): before the fix a client switched branches on its own
whenever a served branch carried a `resolve-fork` that abandoned its entry. The resolve-fork was checked only on the
**candidate** branch (signer active there at `abandoned.seq − 1`), so a removed authority (a stolen device, or a used
recovery code) and the server could fork before the removal, re-activate the removed authority there, add a recovery
authority of their own, resolve, remove the owner's device and install an attacker identity; up-to-date clients then
switched silently. The fix makes a fork a hard stop until the user accepts a resolution explicitly and checks the
candidate against the client's own branch (resolver active there, no entries by authorities removed there, removals of
its active authorities only by its active authorities; authorities removed there stay distrusted for AK delivery).

- **M3 (TODO):** extend the log-authorisation model by fork resolution: two branches, `resolve-fork`, and the
  acceptance rule FR-5 evaluated against the client's own branch; query that an accepted branch never re-activates an
  authority removed in the client's branch and that every accepted removal of an active authority is authorised in it.
- **M4 (TODO):** add the attacker capability "removed authority + server present a resolving branch" to the removal
  and rotation model and show that a client that saw the rotation does not deliver a later AK to the removed
  authority (also not after an explicit resolution, `Saved.Distrust`). The `.pv` files are unchanged until then.
