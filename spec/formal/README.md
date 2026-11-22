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
removed) or **documented limits**. ProVerif 2.05; the three models together run in about 45 s (M4 ≈ 40 s, M1 and M2
under 1 s each).

## Status

| Model | Protocol | File | Status |
|---|---|---|---|
| M1 | Device pairing (review C2) | `m1-pairing.pv` | done, all properties proved |
| M2 | Signcryption and grant (A8, H4) | `m2-signcryption.pv` | done, all properties proved |
| M3 | Log validation incl. quorum (03) | – | planned (before AP 2.5): a grant is accepted only if a sequence of authorised entries leads to it; quorum entries need t distinct admins |
| M4 | Authorities, recovery codes, AK rotation (C1) | `m4-authorities-recovery.pv` | done; properties proved for clients that saw the rotation; **finding F1** for fresh clients |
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

Protocol as in review C2: N creates its authority bundle and a pairing code `p`; `K_p = KDF(p)`; N uploads
`bN, MAC(K_p, "upload" | account | bN)`; E checks it and replies with `SC(E → N, ctx = {pair, account, kid(bN)},
payload = {AK, head})` and `MAC(K_p, "confirm" | account | bN | kid_E | head)`; N opens the SC with E's bundle and
checks the MAC.

| ID | Query | Result |
|---|---|---|
| P1 | `attacker(AK)`: secrecy of AK, also when `p` **and** E's long-term keys leak after the pairing (phase 1) | true (secret) |
| P2 | `inj-event(EAcceptN(AK, bN)) ==> inj-event(NUpload(bN))`: E accepts only the bundle an honest N uploaded, once | true |
| P3 | `inj-event(NAccept(bN, kid_E, head, AK)) ==> inj-event(ESend(bN, kid_E, head, AK))`: N accepts exactly E's identity, E's log head and E's AK, in exactly this pairing | true |
| S1 | sanity: N without E's confirmation MAC accepts a server-chosen identity, head and AK | false (attack, as expected) |
| S2 | sanity: E without the check of N's MAC sends AK to a server-chosen bundle (separate key `AKs2`) | false (attack, as expected) |

Model-specific choices: the out-of-band transfer of `p` is modelled by **scoping** (each ceremony creates `p` and
gives it to one N and one E process). A `[private]` channel would be equivalent in the real world but ProVerif's
abstraction lets a private message be received many times, which makes the injectivity proof fail spuriously. The log
head is a fresh public value per session (the server knows all heads; the property is that N gets E's current head,
not an older one). E's direction can only agree on `bN`: N learns `kid_E` and the head after its upload, and the
protocol has no third message.

Requirements the proof relies on (should be explicit in the spec): the two MACs are domain-separated (different
labels, here `upload`/`confirm`) and both include the account id; the confirm MAC covers `bN`, `kid_E` and `head`;
N uses a bundle with `kid(bundle) = kid_E` to verify the SC signature.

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

## M4 — authorities, recovery codes, rotation (`m4-authorities-recovery.pv`)

Account with four authorities: D1 (device, random keys), D2 (device, random keys), P (PRF passkey, A9 keys from its
secret) and R (recovery code, A9 keys from the code bits); the genesis entry is pinned by the clients. Phase 0: `AK0`
is delivered by SC from D1 to D2, P and R (envelopes are public and kept by the server forever); the owner removes D2
and R and rotates (`rotate` entry at seq 1 naming the new active set {D1, P}, signed by D1; `AK1` by SC to P, with
`ctx` bound to the rotate entry's hash); a stateful client syncs and stores the head. Phase 1: R's code and D2's keys
leak; the owner keeps signing seq-2 entries with D1 and P.

| ID | Query | Result |
|---|---|---|
| R1 | `attacker(AK1)`: secrecy of AK' against the holder of the removed authorities' secrets and all old envelopes | true (secret) |
| R2 | a client that has seen the rotation accepts a later entry only if an honest remaining authority signed it (removed authorities cannot sign accepted entries) | true |
| R3 | that client accepts as the new AK only the genuine `AK1` (the removed authorities cannot inject an AK') | true |
| S1 | sanity: without rotation the holder of a removed authority learns the AK in use (`AK0`) | false (attack) |
| S2 | sanity: a client whose state shows no rotation accepts entries signed by the removed authority | false (attack) |
| L1 | **known limit / finding F1**: a fresh client (no stored head) accepts an AK not created by the owner — fork | false (attack) |
| L2 | **known limit / finding F1**: same — rollback to the genesis state | false (attack) |

Model-specific choices: a bounded chain (genesis, one rotate, one later entry), the rotate body lists the new active
set (size 2), seq values are constants. The stateful client checks that the SC sender of the new AK is active after
the rotation (03 §2 rule 4 is stricter: the sender must be a signer of the entry). The scenario uses D1 as the acting
authority; recovery with the code itself (R signs the `rotate` that removes R) gives the same result for clients
that saw the rotation, because R is no longer active in their state (argued, not a separate run).

## Findings

### F1 (M4, genuine gap): a removed authority plus the server can fork or roll back a *fresh* client

Attack (L1, trace found by ProVerif): after D2 (a stolen phone) has been removed and AK rotated, the thief gives D2's
keys to the server. A new device of the owner unlocks with the PRF passkey P and has no stored log head. The server
serves a forked log: genesis (genuine) and an alternative seq-1 `rotate`, signed by D2 — which **was** active after
genesis — that adds an attacker authority; the attacker authority sends `SC(attacker → P, AK_fake)`. The fresh client
validates this log correctly and accepts `AK_fake`. L2 is the simpler variant: the server shows only genesis and an
epoch-0 envelope signed by D2 with an attacker-chosen AK. The same works with a removed or used recovery code, and
for an existing device that had not synced the rotation before the removed secret leaked.

Consequence: the genuine `AK1` stays secret (R1) and synced devices are safe (R2, R3), but everything the user enters
or edits on the forked device (new items, re-shares, a new passkey wrap) is under keys the attacker knows, and the
forked log can show the user an account state of the attacker's choosing. Removal plus rotation therefore does not
neutralise a removed authority towards fresh clients; the 00 known limits "full rollback on a fresh client" and
"forking" understate this, because they read as consistency problems while here they become a confidentiality
problem for new data. A paired device (M1) is not affected: pairing hands over the authenticated head.

Proposed fix (in order of value):
1. **Fresh devices start unconfirmed.** A device that joined by passkey or recovery code (not by pairing) must not
   create or modify items, grants or wraps until its account-log head is confirmed by another active device of the
   account (head cross-check over SC, i.e. the Phase 2 cross-check of H1, made mandatory for this case and moved to
   Phase 1). Until then it shows "unconfirmed device". When the user has no other device (full-loss recovery), it
   shows the authority history (removals with dates) and requires explicit confirmation; this residual case is stated
   as a known limit.
2. **Bind envelopes to the log position.** AK envelopes use `ctx = {op: "ak", account, entry_hash}` of the entry that
   created them (as in the model), so envelopes cannot be mixed across histories; the client checks that the sender
   signed that entry (03 §2 rule 4).
3. **Persist heads where the authenticator can.** Optionally store the latest head hash in the passkey (WebAuthn
   `largeBlob`) and refuse logs that do not extend it; best effort only, not all platforms support it.
4. **External witnesses (Phase 3/4).** Head gossip with the user's contacts or an append-only witness turns the fork
   into a detectable event even for full-loss recovery.

The queries L1/L2 stay in the suite marked `=> false` as the precise statement of the limit; when fix 1 is specified,
the fresh client will be modelled as "unconfirmed" and the queries changed to the confirmed client.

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
  the head"; detection by comparing heads is tested in the harness.
- **CBOR parsing** and canonicality (A12, strict decoding): assumed injective; tested by fuzzing and the differential
  CBOR test.
- **Strict Ed25519 verification**, small-order keys (A5), ML-DSA details: implementation tests (Wycheproof).
- **Computational soundness** of the hybrid KEM/signature combiners; low-entropy secrets (not used: all codes have 130
  bits).
- **Full log validation** with unbounded chains, quorum and role changes: M3. **Vault epochs and removal**: M5.
- **Human factors**: the user typing the pairing code into the wrong device, a social-engineered attacker device in
  pairing, names shown during pairing.
- **Availability** (the server can always refuse service).
