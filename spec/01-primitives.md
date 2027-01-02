# 01 Primitives, constructions, encoding

Draft 1. Implements review decisions A1–A15 (`review-draft0.md`). Rule identifiers (`CA-1`, `SG-2`, …) are referenced
by tests and by the attack matrix (06).

## 1. Algorithm allow-list (format v1)

| Purpose | Algorithm | Reference |
|---|---|---|
| Hash `H` | SHA-256 | FIPS 180-4 |
| KDF | HKDF-SHA-256 | RFC 5869 |
| MAC | HMAC-SHA-256 | RFC 2104 |
| AEAD (native clients) | XChaCha20-Poly1305 (`golang.org/x/crypto`) inside CAEAD (§3) | draft-irtf-cfrg-xchacha |
| AEAD (share and request pages only) | AES-256-GCM inside CAEAD-GCM (§4), WebCrypto | NIST SP 800-38D |
| Password KDF (share links only) | PBKDF2-HMAC-SHA-256, 600 000 iterations, WebCrypto on the page, Go `crypto/pbkdf2` in `core/crypto` (08 §3) | RFC 8018 |
| Signature | Ed25519 (pure) **and** ML-DSA-87, both required (§6) | RFC 8032, FIPS 204 |
| Public-key encryption | HPKE base mode, KEM = MLKEM1024-P384 (ML-KEM-1024 + P-384, ID `0x0051`), KDF = HKDF-SHA-256 (`0x0001`), AEAD = ChaCha20-Poly1305 (`0x0003`) (§8) | RFC 9180, draft-ietf-hpke-pq, FIPS 203 |
| Device-local key protection | platform key store (Secure Enclave, StrongBox/Keystore, TPM, OS keyring), then HKDF | 02 §7 |
| Randomness | OS CSPRNG (`crypto/rand`, `SecRandomCopyBytes`, `SecureRandom`, `crypto.getRandomValues`) | – |

Nothing outside this table may be used for a security purpose. This table is **generation 1** (§1.1). A new algorithm
requires a new generation (G5); 28 fixes when and how one is introduced and what each worst case means.
Go implementations use the standard library (`crypto/sha256`, `crypto/hkdf`, `crypto/hmac`, `crypto/ed25519`,
`crypto/mldsa`, `crypto/mlkem`, `crypto/hpke`, `crypto/ecdh`) plus the modules approved in A15:
`golang.org/x/crypto` (XChaCha20-Poly1305), `github.com/fxamacker/cbor/v2` (strict mode), `filippo.io/edwards25519`
(A5 checks), and `golang.org/x/text/unicode/norm` for the NFC check of EN-4 only (OI-22); since 2026-12-21 also
`github.com/transparency-dev/merkle` for the Merkle proofs of the transparency log (in `core/tlog` only, spec/20;
the hashing stays SHA-256 from this table) and `github.com/cloudflare/circl/sign/slhdsa` for the update channel
(below). Any other module in `core/` needs a PR with reasons (depguard allow-list, docs/engineering.md).

The update channel (16) is not part of a generation and has its own set: SSHSIG with `sk-ssh-ed25519` and Ed25519
(16 UP-4), and from its switch to hybrid signatures (16 §10, client side implemented, switch pending) additionally
**SLH-DSA-SHAKE-128s** (FIPS 205, pure, deterministic) from `github.com/cloudflare/circl/sign/slhdsa` (pinned,
imported only by `core/crypto`; until 2026-12-21 an adapted copy), with keys derived from CTAP2 `hmac-secret`
through HKDF (16 PQ-1).
SLH-DSA is used for nothing else.

The transparency log's C2SP formats (20 §2) are not part of a generation either. The log uses **Ed25519** for the log
key's checkpoint signatures (signed-note type 0x01, 20 LK-1) and for co-signatures (type 0x04), and **ML-DSA-44** (FIPS
204, empty context) for co-signatures (type 0x06), from `crypto/ed25519` and `crypto/mldsa` of the standard library
inside `core/crypto`. ML-DSA-44 is used for nothing else. Like the session signatures (SS-4), the classical log
signature protects no content and nothing a client relies on (20 LK-4): it gives access to C2SP witnesses and evidence for third parties, and the evidence loses its
value at W-Q unless an ML-DSA-44 log line is added (20 LK-5). A co-signer with both keys counts only if both lines
verify (20 CO-1); one with Ed25519 alone is classical only and is bounded by `pq_min` (20 CO-6).

### 1.1 Generations

A generation is one fixed algorithm set: the table above is generation 1. It is not the entry format version `v`
(03 §2.1), which versions structures, and not `min_version` (03 AL-7). A client implements a fixed list of
generations (today only 1); nothing negotiates one (CM-1). A test build (tag `symbolon_testgen`, never a release, 28
CM-17) adds generation 254 with other algorithms, other lengths and the label prefix `symbolon/testgen-254/` in place
of `symbolon/v1/`; it exists so that nothing above hard-wires generation 1.

- GN-1 (every stored object names its generation): the outputs of CAEAD (§3), CAEAD-GCM (§4) and therefore Wrap (§5)
  start with the generation byte `g`; `Signature` (§6), `Bundle` (§7), `Envelope` (§9) and log entries (03 §1)
  carry the field `g`. In generation 1, `g` is `1`.
- GN-2 (bound, not only stated): `g` enters the derivation of every object that names it (the CAEAD and CAEAD-GCM
  info, the signed message `m`, the SC info, `kid` through `CBOR(Bundle)`, `entry_hash` through `EntryCore`).
  Changing the byte or field breaks the object; it never makes a reader use another algorithm on the same bytes.
- GN-3 (one generation per object): an object of generation `g` is made and opened only with the algorithms of
  generation `g`. A signature verifies only under a bundle of its own `g`; an envelope's `g` is the generation of the
  recipient bundle its `recipient` kid names (the KEM that opens it); the signature inside it has the sender's `g`.
  A log entry's `g` fixes only its hash and encoding: each of its signatures is checked under the `g` of its signer's
  bundle, so one entry may carry signatures of several generations (a `rekey-authority`, an org quorum during a
  switch). Symmetric keys (AK, TK, IK, `KEK_dev`) have no generation: the same key may seal objects of two
  generations, because `g` is part of every derivation from it (GN-2).
- GN-4 (hashes): a **reference** to another object (`prev`, `ref`, `org_ref`, `at`, `abandoned`, `entry` in an
  envelope ctx, a kid) is the hash that object has in its own generation. A **content** hash (`payload_hash`, the
  hashes of wrap blobs in bodies, `H(ad)`) uses `H` of the containing object's generation: the entry's `g` for log
  entries, the covering signature's `g` for signed structures, the object's `g` for CAEAD.
- GN-5 (unknown generations): a `g` the client does not implement is `crypto.ErrGeneration`, reported as "update
  needed" like `logs.ErrUnsupportedVersion` and with the same caveat (EV-2: not evidence of authenticity). An object
  of a lower generation that appears after the account's `set-generation` (03 §4.4, reserved) is refused as a
  downgrade (G5).
- GN-6 (derived values carry no tag): MAC tags, HKDF outputs, `kid`s, fingerprints, safety numbers and codes are
  recomputed in the context of an object that names its generation. Session signatures (§6.1) carry none either:
  they are Ed25519 only, live at most one server session and are never stored.
- GN-7 (no reuse across generations): a secret is never used under two generations with the same derivation. Every
  derivation of generation `g ≥ 2` from a secret (PRF input and `hmac-secret` salt, authority seed, `K_bind`) has
  its own labels, so a PRF output, a code or a key of generation `g` gives nothing in `g+1` and the other way round.
  Implemented as one label prefix per generation (`crypto.LabelOf`); a derived authority and its `K_bind` are
  re-derived in the generation of the authority's record bundle, and a wrap of an authority seed carries the seed's
  generation (28 CM-19).
- GN-8 (bounds): length bounds applied before decoding (bundles, signatures, emergency requests; 28 CM-20) cover every
  generation the client implements, and so do the API contract and the schema.

## 2. Notation and helpers

- `‖` is byte concatenation. `H(x)` = SHA-256(x), 32 bytes.
- `LABEL(x)` = ASCII `symbolon/v1/` ‖ ASCII `x`. Every `x` used anywhere is listed in the registry (§13).
- `len16(x)` = length of `x` as 2-byte big-endian unsigned integer; `x` MUST be at most 65 535 bytes. Purpose labels
  (the `label` argument of CAEAD, Wrap, Sign and MAC) are 1 to 255 bytes; Wrap prefixes `wrap/` (§5), so the label
  inside CAEAD is at most 260 bytes. Both fit len16 by far; the limit only keeps registry names short.
- `u64be(n)` = `n` as 8-byte big-endian unsigned integer (used only inside hash inputs); `u32be(n)` the same with 4
  bytes.
- `HKDF(ikm, salt, info, L)` = HKDF-Expand(HKDF-Extract(salt, ikm), info, L) with SHA-256. An "empty" salt is the
  zero-length string (RFC 5869 then uses 32 zero bytes).
- `CBOR(v)` = deterministic CBOR encoding of `v` (§12). When a structure contains `CBOR(x)` as a field, it is embedded
  as a byte string.
- `random(n)` = `n` bytes from the CSPRNG.
- `MAC(K, label, msg)` = HMAC-SHA-256(K, `LABEL("mac") ‖ len16(label) ‖ label ‖ H(CBOR(msg))`), 32 bytes. MACs are
  compared in constant time, and so are key commitments (`ak_commit`, `tk_commit`) and binding tags (02 AB-2).
- Wiping (best effort, review note R1-8 of 2026-12-21): the core clears an unwrapped seed, a KEK and an HPKE
  plaintext once it no longer needs them (`crypto.Secret.Wipe`), and the keys of an authority it derived but does not
  keep (`crypto.AuthorityKeys.Wipe`: seed and Ed25519 key cleared, ML-DSA and ML-KEM keys dropped). Go may have made
  copies (stack growth, the garbage collector), so this narrows a later memory read (core dump, swap) and is no
  guarantee; keys the unlocked client keeps on purpose (07 KS-5) are not wiped.

## 3. Context-committing AEAD `CAEAD` (A2)

XChaCha20-Poly1305 is not key-committing (paper §4, rule R7). CAEAD applies the UtC transform (Bellare and Hoang,
EUROCRYPT 2022) with HKDF as the committing PRF and additionally commits to the label and the associated data
(context commitment, closes review M4).

```
CAEAD.Seal(K, label, ad, pt):                 # K: 32 B, label: registered text, ad: CBOR map, pt: bytes
    g       = 0x01                                            # generation byte (§1.1)
    n       = random(24)
    adb     = CBOR(ad)
    info    = LABEL("caead") ‖ g ‖ len16(label) ‖ label ‖ H(adb)
    C ‖ Ke  = HKDF(ikm = K, salt = n, info, L = 64)          # C = first 32 B, Ke = last 32 B
    ct      = XChaCha20-Poly1305.Seal(key = Ke, nonce = n, aad = H(adb), pt)
    return g ‖ n ‖ C ‖ ct                                     # 1 + 24 + 32 + |pt| + 16 bytes

CAEAD.Open(K, label, ad, s):
    CA-1  |s| ≥ 73, else fail
    CA-2  g = s[0], n = s[1:25], C = s[25:57], ct = s[57:]; g ≠ 0x01: crypto.ErrGeneration if the client does not
          implement g (GN-5), else open with generation g's construction
    CA-3  recompute C' ‖ Ke from K, n, g, label, ad; if not ConstantTimeEqual(C, C'): fail
    CA-4  pt = XChaCha20-Poly1305.Open(Ke, n, H(adb), ct); on failure: fail
    return pt
```

- CA-5: every failure returns the same error value (`crypto.ErrAuth`) and does not reveal which check failed. The
  one exception is an unknown generation byte (CA-2, `crypto.ErrGeneration`): it is in clear and depends on no key.
- CA-6: `K` is exactly 32 bytes. `label` names the purpose (§13), so a ciphertext for one purpose never opens under
  another (paper mitigation KS).
- CA-7: `ad` MUST contain every plaintext field the receiver relies on (paper mitigation AD). The AD schemas are fixed
  per label in 02 §11 and 04.

## 4. CAEAD-GCM for the browser pages (A13)

Used only by `symbolon-share` pages and by native clients that create share or request links (Go:
`crypto.CAEADGCMSeal`/`CAEADGCMOpen`; vectors `caead-gcm.json`, also checked by the page). Same derivation as CAEAD,
WebCrypto only on the page:

```
CAEAD-GCM.Seal(K, label, ad, pt):
    g       = 0x01
    n       = random(12)
    info    = LABEL("caead") ‖ g ‖ len16(label) ‖ label ‖ H(CBOR(ad))
    C ‖ Ke  = HKDF(ikm = K, salt = n, info, L = 64)
    ct      = AES-256-GCM.Seal(key = Ke, iv = n, additionalData = H(CBOR(ad)), pt)     # 16-byte tag
    return g ‖ n ‖ C ‖ ct                                     # minimum length 61
Open: as CA-1…CA-5 with the lengths 1 / 12 / 32 / ≥ 16 (minimum 61 bytes). The page knows only generation 1 and
refuses any other byte.
```

The page receives `ad` as raw CBOR bytes from the server and hashes exactly those bytes; it never re-encodes.

## 5. Key wrapping `Wrap` (A3)

`Wrap(KEK, label, ad, key) = CAEAD.Seal(KEK, "wrap/" ‖ label, ad, key)`, `Unwrap` accordingly. The wrapped value is a
32-byte key or a 176-byte seed unless stated otherwise. Every wrap label and its AD schema is listed in 02 §11. The AD
MUST include the identifier of the wrapped key or its owner and its epoch.

## 6. Signatures `Sign` (A4, A5)

```
Signature = { g: 1, ed: bytes(64), ml: bytes(4627) }

Sign(keys, label, msg):                        # msg: CBOR value
    m  = LABEL("sig") ‖ g ‖ len16(label) ‖ label ‖ H(CBOR(msg))     # g: one byte, 0x01
    ed = Ed25519.Sign(keys.ed_private, m)
    ml = ML-DSA-87.Sign(keys.ml_private, m, ctx = "symbolon/v1")       # hedged signing (FIPS 204 default)
    return { g, ed, ml }

Verify(bundle, label, msg, sig):
    SG-1  sig decodes strictly; g = bundle.g (GN-3, an unknown g is crypto.ErrGeneration); |ed| = 64, |ml| = 4627
    SG-2  Ed25519.Verify(bundle.sig_ed, m, ed) with canonical S (S < L) and canonical R encoding (Go default,
          cofactorless)
    SG-3  ML-DSA-87.Verify(bundle.sig_ml, m, ml, ctx = "symbolon/v1")
    SG-4  both verify; otherwise fail with crypto.ErrSignature
```

- SG-5: the Ed25519 public key in a bundle is checked once when the bundle is parsed (BV-2). There is no Ed25519-only
  or ML-DSA-only mode. Signature algorithms change only with a generation, and a key holder then gets a bundle of the
  new generation: authorities by `rekey-authority` (03 §4.4), identities by `rotate`, machines and witnesses by being
  granted or configured anew (28 §4). One signature never mixes generations. The only Ed25519-only signatures are the session
  signatures of §6.1, which authenticate requests to the server and are never verified by clients, and the C2SP
  signatures of the transparency log (§1), which are not `Sign` and cover no account data.
- Where a list of signatures needs signer identification (log entries), the container is
  `SignerSig = { kid: bytes(32), sig: Signature }`. Elsewhere the signer follows from the context (item and head
  authors, SC sender).
- Test vectors for ML-DSA contain fixed signatures for verification; implementations MAY sign deterministically in
  tests.

### 6.1 Session signatures (server requests only, OI-27)

```
SessionKey = Ed25519 key pair from random(32)            # per server session, never stored beyond it

SessionSign(sk, label, msg):                   # msg: CBOR value
    m = LABEL("session-sig") ‖ len16(label) ‖ label ‖ H(CBOR(msg))
    return Ed25519.Sign(sk, m)                 # 64 bytes

SessionVerify(pk, label, msg, sig):
    SS-1  pk is 32 bytes, a canonical encoding of a curve point, not of small order (as BV-2); else ErrPublicKey
    SS-2  Ed25519.Verify(pk, m, sig) with |sig| = 64, canonical S (S < L) and canonical R; else ErrSignature
```

- SS-3: a session key is generated by the client for one server session (05 §17), certified once by a hybrid
  signature (an authority's `Sign` under `server-signin`) or by a WebAuthn assertion, and used only for request
  proofs under `server-request`. Nothing a client relies on is ever signed with it.
- SS-4 (post-quantum): session signatures are Ed25519 only. Forging one gives at most the server-side access of
  that session until it expires (≤ 7 days), which is no more than a malicious server has (00); confidentiality and
  integrity of content never depend on it. The prefix `session-sig` keeps session signatures apart from the Ed25519
  part of hybrid signatures.
- Test vectors: `spec/test-vectors/session-sig.json`.

## 7. Key bundles and key identifiers (A6, A9)

```
Bundle = { g: 1, sig_ed: bytes(32), sig_ml: bytes(2592), kem: bytes(1665) } # kem = ek_ML-KEM (1568) ‖ uncompressed P-384 point (97)
kid    = H(LABEL("kid") ‖ CBOR(Bundle))                                     # 32 bytes, always the full hash
```

Bundle validation (on every bundle taken from the server, a log, a pairing message or a QR code):

- BV-1: strict CBOR, exactly these four keys, `g = 1` (another implemented generation has its own key set; an
  unknown one is `crypto.ErrGeneration`), exact lengths.
- BV-2: `sig_ed` is the canonical encoding of a curve point (re-encoding equals the input) and the point is not of
  small order (`[8]A ≠ identity`, checked with `filippo.io/edwards25519`) (A5).
- BV-3: `sig_ml` is a valid ML-DSA-87 public key encoding (FIPS 204 `pkDecode`).
- BV-4: the first 1568 bytes of `kem` pass the ML-KEM-1024 encapsulation-key check (FIPS 203 §7.2); the last 97 bytes
  are the uncompressed encoding `0x04 ‖ x ‖ y` of a point on P-384 with x, y < p. No other encoding of the point
  (compressed, hybrid) passes, so one key has one bundle and one kid; the curve has cofactor 1, so there are no
  low-order points. Checked against Wycheproof and NIST ACVP in `spec/test-vectors/external/` (OI-302).
- BV-5: a failing bundle is rejected with `crypto.ErrPublicKey`; nothing derived from it is used.

**Key seeds (A9).** All private keys of a bundle come from a 176-byte seed:

```
seed[0:32]    Ed25519 private seed
seed[32:64]   ML-DSA-87 seed ξ (FIPS 204 KeyGen_internal)
seed[64:128]  ML-KEM-1024 seed d ‖ z (FIPS 203 KeyGen_internal)
seed[128:176] P-384 private key, big-endian, in [1, n − 1]
```

- Derived authorities (PRF passkeys, recovery codes, pairing): `seed = HKDF(ikm = secret, salt = authority_id,
  info = LABEL("authority-seed"), L = 176)`; `secret` is at least 16 bytes.
- Random key holders (device authorities, identity epochs, machines): `seed = random(176)`. The seed is the stored
  private material (02 §11).
- A seed whose P-384 part is out of range is refused with `crypto.ErrKeySize`. A random or derived seed has one with
  probability about 2^-194, so there is no second try.
- The KEM private key is assembled from the ML-KEM and P-384 components (A9) with Go's
  `hpke.NewHybridPrivateKey`, not from the 32-byte seed of the KEM (OI-15, decided).

## 8. HPKE (A7)

Base mode, single shot: `enc, ctx = SetupBaseS(pk, info)`, `ct = ctx.Seal(aad, pt)` (Go: `hpke.NewSender(pk, KDF,
AEAD, info)` then `Seal(aad, pt)`). Each context seals exactly one message. `enc` is 1665 bytes. HPKE is never used
alone for key material between principals: every use goes through SC (§9) except inbound request-link submissions
(05 §13, explicit R11 exception).

Request links use a second suite because their submitter page has only WebCrypto (18 §2, RL-20): suite 1 is
DHKEM(X25519, HKDF-SHA256) (`0x0020`), HKDF-SHA256, AES-256-GCM, base mode, single shot, `enc` 32 bytes (Go:
`crypto.RequestSeal`/`RequestOpen`; vectors in `request-link.json`). It is used for nothing else. A hybrid suite
replaces it on the page when WebCrypto ships the hybrid KEM in every engine (OI-11).

## 9. Signcryption `SC` (A8, rule R11)

Public-key encryption does not authenticate the sender (paper §6). The sender signs, then encrypts. The signed message
names the recipient (no surreptitious forwarding); the HPKE info names the sender.

```
Envelope = { g: 1, sender: bytes(32), recipient: bytes(32), ctx: bytes, enc: bytes(1665), ct: bytes }
           # ctx = CBOR(ctx map), embedded as byte string

SC.Seal(sender_keys, recipient_bundle, ctxmap, payload):           # payload: bytes
    ctx  = CBOR(ctxmap); s = kid(sender bundle); r = kid(recipient_bundle)
    sig  = Sign(sender_keys, "sc", { ctx, sender: s, recipient: r, payload_hash: H(payload) })
    enc, ct = HPKE(recipient_bundle.kem,
                   info = LABEL("sc") ‖ g ‖ H(CBOR({ ctx, sender: s, recipient: r })),     # g = recipient_bundle.g
                   aad  = H(ctx),
                   pt   = CBOR({ payload, sig }))
    return { g, sender: s, recipient: r, ctx, enc, ct }

SC.Open(recipient_keys, expected_sender_bundle, expected_ctxmap, envelope):
    SC-1  envelope decodes strictly; size limits: ctx ≤ 4 KiB, payload ≤ 256 KiB
    SC-2  recipient = kid(own bundle) and sender = kid(expected_sender_bundle), else fail; g = the g of the own bundle that `recipient` names (GN-3)
    SC-3  ctx = CBOR(expected_ctxmap) byte for byte (the caller states what it expects)
    SC-4  HPKE open with the same info and aad; decode pt strictly
    SC-5  Verify(expected_sender_bundle, "sc", { ctx, sender, recipient, payload_hash: H(payload) }, sig)
    SC-6  the caller then checks that the sender was authorised for this ctx by the relevant log (03) and that the
          envelope is bound to that log entry: either the entry references H(envelope bytes) (op "tk") or the ctx
          names the entry_hash and the sender signed exactly that entry (op "ak", AK-3)
```

The `ctx` maps of v1 (`op` values) are fixed in 02 §10. An unknown `op` is rejected.

## 10. Codes: recovery codes and pairing codes (A10)

```
b      = random(17); b[0] &= 0x03                       # 130 random bits, top 6 bits zero
h      = H(LABEL("code-check") ‖ b)
chk    = (h[0] << 2) | (h[1] >> 6)                      # top 10 bits of h
V      = int(b) · 2^10 + chk                            # 140-bit integer
text   = Crockford Base32 of V, exactly 28 symbols, most significant first,
         alphabet 0123456789ABCDEFGHJKMNPQRSTVWXYZ, shown as 7 groups of 4 joined by "-"
```

Parsing (CD-1…CD-4):

- CD-1: upper-case the input; remove `-` and ASCII spaces; map `O→0`, `I→1`, `L→1`.
- CD-2: exactly 28 symbols from the alphabet remain, else reject (`U` and every other character are rejected).
- CD-3: decode to `V`; `b` = top 130 bits as 17 bytes (top 6 bits zero by construction); recompute `chk`.
- CD-4: reject on checksum mismatch. The 17 bytes `b` are the code secret.

## 11. Human-comparable values (A11, A14)

- **Safety number** of two accounts with genesis identity kids `kA`, `kB` (02 §4):
  `okm = HKDF(ikm = H(LABEL("safety-number") ‖ min(kA, kB) ‖ max(kA, kB)), salt = empty,
  info = LABEL("safety-number-digits"), L = 60)`; min and max compare bytewise. Group `i` (0…11) is the big-endian
  uint40 of `okm[5i : 5i+5]` mod 100 000, printed with 5 digits (leading zeros). Shown as 12 groups (3 rows of 4) and
  as a QR code of the same digits.
- **Fingerprint** of a 32-byte identifier `x` (machine kid, account genesis kid, org genesis hash): the first 140 bits
  of `x` (`int(x[0:18]) >> 4`) in Crockford Base32, 28 symbols, 7 groups of 4. No checksum. This exceeds the A14
  minimum of 128 bits and looks like a recovery code, which users already know.

## 12. Encoding

- EN-1: deterministic CBOR (RFC 8949 §4.2.1 core deterministic encoding) for everything that is signed, hashed, MACed
  or used as AD. Decoders reject indefinite lengths, tags, duplicate keys, floats, simple values other than `false`,
  `true` and `null`, non-canonical integers and lengths, and any input that is not byte-identical to its own
  re-encoding (`core/cbor`). The rules hold at every depth of a document, also where a value is decoded without a
  schema (a log body checked for NFC, an unknown policy value) or kept as raw bytes inside a typed structure (an
  entry body, a relay proposal's body): after decoding, `core/cbor` scans every data item of the document (shortest
  heads, text keys in strictly increasing bytewise order, valid UTF-8, no floats or other simple values)
  (review notes R1-3, R1-4 of 2026-12-21; before, such values could carry floats, non-text keys, duplicate keys or a
  non-canonical encoding that another implementation would reject).
- EN-2: map keys are text strings, at every depth (EN-1). Schemas in this spec use the notation `{ key: type, ?optional: type }`. Optional
  keys are absent, never `null`, unless `null` is listed. Unknown keys in any structure are rejected (no silent
  extension).
- EN-3: types: `bytes(n)` exactly `n` bytes; `bytes` any length within the stated limit; `uint` 0…2^64−1; `text`
  UTF-8; `bool`; `[T]` array; `id` = `bytes(16)` random identifier; `kid` and `hash` = `bytes(32)`.
- EN-4 (A12): every `text` value in a signed, hashed or AD structure MUST already be in Unicode NFC. Verifiers reject
  non-NFC text; they never normalise. Writers normalise user input before encoding. Go: `core/text.CheckNFC` (valid
  UTF-8 and NFC, else `text.ErrNotNFC`). The item plaintext follows the same rule (04 IT-10). Unicode version
  (documented 2026-12-21, review note R1-11): the Go core checks NFC with the Unicode 17.0.0 tables of
  `golang.org/x/text` (pinned in `go.mod`; Go ≥ 1.27 selects them). Normalization stability makes NFC text with only
  code points assigned in both versions agree across versions; a code point that is unassigned for the writer but a
  combining mark (non-zero canonical combining class) for a newer verifier can make the verifier reject text the
  writer took for NFC, never the other way round (a newer writer's output stays NFC for an older verifier). Every
  client app runs the same Go core (01 §8, OI-1), so the versions agree; a second implementation MUST use Unicode
  17.0.0 NFC data, and a change of the Unicode version follows EN-4a. The share-link and request-link pages (08, 18)
  are the exception: they use the browser's `String.prototype.normalize` (EN-4a).
- EN-4a (Unicode version, OI-296; confirmed by the owner 2026-12-25, built with the first change): the Unicode
  version of the NFC check is part of the format (`core/text.UnicodeVersion`). `TestUnicodeVersion` fails when an
  update of `golang.org/x/text` or of the Go toolchain (x/text selects its tables by Go version) changes `norm.Version`;
  CI runs it in every module that builds a shipped binary (`make unicode-version`: root, `desktop`, `android/gobind`).
  A change of the version is a format change: its own PR with a release note and, in the same release:
  1. Writers normalise with the current version.
  2. Verifiers accept text that is NFC under the current version or under any earlier version of the format, for
     good and not only for a transition: log entries and item blobs signed under an earlier version stay in logs and
     replicas and must still verify on a new device (03 LV-7, 04 IT-10). The check of an earlier version `v` needs
     no second set of tables: a generated list `D(v)` holds the code points unassigned in `v` that the current
     version does not treat as inert starters (non-zero combining class, a canonical decomposition, or part of a
     canonical composition). For `v` they are starters that never combine, and Unicode's normalization stability
     keeps every code point assigned in `v` as it was, so text is NFC under `v` exactly when every part between
     code points of `D(v)` is NFC under the current tables. Text without a code point of `D(v)` gets the same answer
     under both versions.
  3. Inputs of a KDF or a PIN check (08 SL-6, 18 RL-6, 05 SK-6, 07 KS-19) are normalised, not checked, so the
     change gives a different key or PIN for a secret with a code point of `D(v)`. A client of the new version that
     fails with such a secret retries once with its normalisation under `v` (the same split, normalising the parts),
     and says so; for a PIN with a retry counter that retry costs an attempt. Secrets without such a code point are
     unaffected.
  4. Comparisons of text for equality or uniqueness (field names of a form, 18 RL-9; duplicates on import, 11 IE-19;
     hosts) compare the forms normalised under the current version.
  Security of the wider acceptance in 2.: signatures, MACs, hashes and AD cover the encoded bytes and verifiers
  never normalise (EN-4), so a verifier still accepts only bytes that a key holder wrote, and a server (A12) gains
  nothing. What 2. gives up is one encoding per canonically equivalent text, and only for text with a code point of
  `D(v)`: two names that the current version treats as equal (marks in another order around a new mark) can both
  verify; 4. keeps them apart where uniqueness matters, and no identity or authorisation depends on such text (keys
  and ids do; the hosts of autofill and icons, 04 AF-2, are compared under 4.). The share-link and request-link pages normalise and check with the browser engine's Unicode version,
  which nobody controls; a mismatch concerns only text and passwords with code points new in one of the two
  versions and fails closed (content shown as damaged, a password that does not open the link): availability,
  not confidentiality or integrity.
- EN-5: `time` values are seconds since the Unix epoch, informational only; nothing depends on them for security
  except where stated (share-link expiry is server-enforced).
- EN-6: size limits are enforced before allocation: CBOR document ≤ 16 MiB, nesting ≤ 16, arrays ≤ 65 536 elements,
  maps ≤ 4 096 pairs; tighter limits per structure where stated.
- EN-7: protobuf is transport only. Signed, hashed and AD bytes are carried as opaque `bytes`.

## 13. Label registry

Every label is prefixed `symbolon/v1/` when used through `LABEL`. Labels used as the `label` argument of CAEAD, Wrap,
Sign or MAC are prefixed implicitly by their construction (§3–§6). A label MUST NOT be reused for another purpose; a
label used by two constructions below is listed with both.

| Label | Construction | Used in |
|---|---|---|
| `caead` | HKDF info prefix | CAEAD and CAEAD-GCM (§3, §4) |
| `sig` | signature prefix | Sign (§6) |
| `mac` | MAC prefix | MAC (§2) |
| `kid` | hash | key identifiers (§7) |
| `authority-seed` | HKDF info | seeds of derived authorities (§7, 02 §3) |
| `authority-bind` | HKDF info and MAC label | authority binding key and tag (02 §3.4) |
| `sc` | Sign label and HPKE info prefix | signcryption (§9) |
| `code-check` | hash | code checksum (§10) |
| `safety-number` | hash | safety number (§11) |
| `safety-number-digits` | HKDF info | safety number digits (§11) |
| `prf` | WebAuthn PRF input prefix | passkey authorities (02 §3.2) |
| `unlock` | WebAuthn PRF input prefix | security-key unlock of the desktop app (07 KS-9) |
| `touch` | WebAuthn PRF input prefix | touch-only unlock within a session (07 KS-16) |
| `security-key-unlock` | HKDF info | key `K_unlock` of the security-key unlock (07 KS-9) |
| `security-key-touch` | HKDF info | key `K_touch` of the touch-only unlock within a session (07 KS-16) |
| `tpm-pin-stretch` | Argon2id salt prefix | stretching of the TPM PIN (07 KS-19) |
| `tpm-pin-auth` | HKDF info | authValue from the stretched PIN: 16 bytes, hex-encoded (07 KS-19) |
| `tpm-pin-mask` | HKDF info | mask of the sealed platform secret from the stretched PIN (07 KS-19) |
| `device-kek` | HKDF info | device and machine KEK (02 §7) |
| `pairing` | HKDF info | pairing key `K_p` (05 §3) |
| `pairing-id` | HKDF info | pairing rendezvous id (05 §3) |
| `pairing-upload` | MAC label | new device → existing device (05 §3) |
| `pairing-confirm` | MAC label | existing device → new device (05 §3) |
| `pairing-name` | CAEAD | proposed device name during pairing (05 §3) |
| `confirm` | HKDF info | head-confirmation key `K_c` (05 §3.1) |
| `confirm-id` | HKDF info | head-confirmation rendezvous id (05 §3.1) |
| `confirm-request` | MAC label | unconfirmed device → confirming device (05 §3.1) |
| `confirm-response` | MAC label | confirming device → unconfirmed device (05 §3.1) |
| `log-entry` | hash | log entry hash (03 §1) |
| `log/account`, `log/org`, `log/vault` | Sign | log entry signatures, `log/<kind>` (03 §1) |
| `quorum` | Sign | quorum proposals (03 §6, phase 3) |
| `ak-commit` | hash | AK commitment (02 §5) |
| `tk-commit` | hash | TK commitment (02 §9) |
| `authority-name` | CAEAD | encrypted authority names (03 §4) |
| `credential-name` | CAEAD | encrypted names of login-only passkeys (03 §4) |
| `item` | CAEAD and Sign | item body and item signature (04 §1) |
| `vault-head` | Sign and hash | vault head signature and head hash (04 §2) |
| `vault-items` | hash | flat item hash of a vault head (04 §2) |
| `attachment-chunk` | CAEAD | attachment chunks (04 §4) |
| `wrap/ak` | Wrap | device-local AK cache (02 §11) |
| `wrap/ak-prev` | Wrap | AK history chain (02 §5) |
| `wrap/authority` | Wrap | device authority seed and machine seed (02 §11, MK-1) |
| `wrap/identity` | Wrap | identity seed under AK (02 §4) |
| `wrap/tk` | Wrap | TK in the owner's keyring (02 §9) |
| `wrap/ik` | Wrap | item key under TK (04 §1) |
| `wrap/att` | Wrap | attachment key under IK (04 §4) |
| `wrap/state-key` | Wrap | client-state key under the device KEK (07 §3) |
| `wrap/platform-secret` | Wrap | platform secret under `K_unlock` (07 KS-9) |
| `wrap/platform-secret-session` | Wrap | platform secret under `K_touch`, in memory only (07 KS-16) |
| `wrap/request-sk` | Wrap | request-link state (private key, target vault, terms, form) under AK (18 §5) |
| `client-state` | CAEAD | persistent client state (07 §3) |
| `secrets-cache` | CAEAD | machine secrets cache metadata (07 §6) |
| `state-gossip` | CAEAD | head cross-check between own devices (07 §7) |
| `share-key` | HKDF info prefix | share-link content key and access secret (08 §3) |
| `share-password` | PBKDF2 salt prefix | share-link password key (08 §3) |
| `share-access` | hash | share-link verifier stored by the server (08 §3, SL-11) |
| `share` | CAEAD-GCM | share-link content (08 §4) |
| `share-chunk` | CAEAD-GCM | share-link file chunks (reserved, OI-50) |
| `request-key` | HKDF info prefix | request-link form key and access secret (18 §4) |
| `request-password` | PBKDF2 salt prefix | request-link password key (18 §4) |
| `request-access` | hash | request-link verifier stored by the server (18 §4, RL-12) |
| `request-meta` | CAEAD-GCM | request-link form (18 §4) |
| `request-pin` | hash | request-link fragment pin over terms and form (18 §3, RL-1) |
| `request` | HPKE info prefix | request-link submission (18 §6) |
| `share-mail` | CAEAD-GCM | sealed email address of a share or request link (18 §10, MC-4) |
| `mail-code` | hash | stored form of an email confirmation code (18 §10, MC-5) |
| `session-sig` | session signature prefix | SessionSign (§6.1) |
| `server-signin` | Sign | sign-in message certifying a session key (05 §17) |
| `server-request` | SessionSign | request proof (05 §17) |
| `session-token` | hash | stored form of a session token (05 §17) |
| `request-body` | hash | request body in a request proof (05 §17) |
| `webauthn-login` | hash | WebAuthn login challenge binding the session key (05 §17) |
| `poll-token` | hash | stored form of a pairing or confirmation poll token (05 §17) |
| `server-challenge` | MAC label | stateless sign-in challenge under a server key (05 §17 SV-2a) |
| `invite` | hash | account-creation challenge from an invite token (05 §17) |
| `org-invite` | hash | stored form of an org invitation secret (05 §8 SH-3) |
| `account-delete` | Sign | account-deletion request (05 §15.1 AD-1) |
| `export-key` | HKDF info | key of an encrypted client export from its export code (05 §15.2 EX-3) |
| `export` | CAEAD | encrypted client export (05 §15.2 EX-3) |
| `health-reuse` | MAC label | per-run keyed hash for reuse detection (10 HE-13) |
| `health-pwned` | MAC label | cache key of a breach-check result under `K_state` (10 HE-22) |
| `emergency-request` | Sign | emergency activation request (12 §4, EA-11) |
| `emergency-request-id` | hash | `request_hash` of an emergency request (12 §4) |
| `ext-pair-commit` | hash | commitment of the extension's pairing key and nonce (14 BX-10) |
| `ext-pair` | hash | pairing transcript `th` of the browser extension (14 BX-10) |
| `ext-pair-sas` | HKDF info | the 8-digit pairing code of the browser extension (14 BX-10) |
| `ext-pair-key` | HKDF info | pairing key `K_pair` of the browser extension (14 BX-10) |
| `ext-pair-confirm` | MAC label | the app's pairing confirmation to the extension (14 BX-10) |
| `ext-session` | HKDF info | session keys of the extension channel (14 BX-14) |
| `ext-request` | CAEAD-GCM | extension → app request (14 BX-14) |
| `ext-response` | CAEAD-GCM | app → extension answer (14 BX-14) |
| `access-request` | Sign | access request and break-glass request (15 §2, AR-2) |
| `access-request-id` | hash | `request_hash` of an access request (15 §2) |
| `push-sync` | constant plaintext | the start of every push ping, WebPush-encrypted per subscription (17 NT-4) |
| `tlog-leaf` | prefix | `leaf_input` of a transparency-log leaf (20 §2.1) |
| `tlog-account` | hash | account tag of a transparency-log leaf (20 TL-1a) |
| `tlog-cosign` | Sign | witness co-signature of a tree head before the C2SP checkpoints; retired, never reused |
| `tlog-witness-ed25519` | HKDF info | Ed25519 seed of the witness from its seed (20 WI-1) |
| `tlog-witness-ml-dsa-44` | HKDF info | ML-DSA-44 key-generation seed of the witness (20 WI-1) |
| `idp-nonce` | hash | OIDC `nonce` binding an ID token to a server session key (24 IP-6) |
| `idp-subject` | hash | the IdP subject binding stored by the server (24 IP-12) |
| `agent-hint-key` | HKDF info | `K_hint` of an AI agent from the account identity's seed (23 AG-28) |
| `agent-hint` | CAEAD | an AI agent's request for the notification of a locked device (23 AG-29) |
| `agent-confirm-code` | hash | confirmation code of an AI agent's request, over its `request_hash` (23 AG-27) |
| `tuf-pq-salt` | hash | `hmac-secret` salt of a hybrid update-channel key (16 PQ-1) |
| `tuf-pq-key` | HKDF info | SLH-DSA seeds of a hybrid update-channel key (16 PQ-1) |
| `tuf-pq-password` | hash | check value of the root password of an epoch in the credentials file (16 PQ-1c) |

**Retired labels of draft 0 (never reuse):** `passkey-kek`, `recovery-kek`, `recovery-code-check`, `merkle-leaf`,
`merkle-node`, `wrap/gk`, `log/group`, `share-email`, `request-sk` (now `wrap/request-sk`), `request-pk` (now
`request-pin`).

## 14. Memory hygiene of secrets

Go has no reliable way to erase memory: the runtime copies stacks when they grow, spills registers, and the garbage
collector frees heap memory without clearing it. `runtime/secret` (an experiment of the Go toolchain since 1.26,
`GOEXPERIMENT=runtimesecret`, linux/amd64 and linux/arm64 only) erases what a function used. `core/crypto` wraps it
as `crypto.Erase(f)`: with the experiment `secret.Do(f)`, without it `f()`; `crypto.EraseBuilt` says which.

- MH-1 (what runs inside `Erase`): every operation of `core/crypto` that handles a long-lived secret or derives one:
  HKDF (every KEK, `K_unlock`, `K_state`, authority seed and subkey derived from a PRF output, platform secret, code or
  seed), CAEAD seal and open and with them `Wrap` and `Unwrap` (the account key, TKs, IKs, seeds), MAC, HPKE seal and
  open and with them signcryption (`SC`), building authority and session keys from their seeds (and drawing random
  seeds), signing with authority, session, SSH, passkey (29 PA-3) and SLH-DSA keys, Shamir split and combine (12 §3), and the CTAP shared
  secret and decryption with it (the `hmac-secret` output of a security key arrives there). Registers and stack the
  operation used are erased before `Erase` returns, heap memory it allocated when the garbage collector frees it. Not
  inside `Erase`: verification (public data only), Argon2 and the other primitives of the importers (`Argon2` allocates
  up to its memory parameter; the import worker is a process of its own that exits after one file, spec/11 IE-1, and the
  CLI, which stretches the TPM PIN with it, 07 KS-19, after one command), TOTP, WebPush, PBKDF2 and AES-GCM of the share
  and request pages.
- MH-2 (results): a result that outlives the operation and is not secret (a ciphertext, a signature, a MAC tag, an
  encapsulated key, a public key) is written into memory allocated before `Erase`, at its final size, so that the
  runtime does not track it until it is freed. A secret result (a key, a plaintext, a seed, a share, the expanded
  private keys of an authority) is allocated inside, so that the runtime erases it when it is freed.
- MH-3 (no growth): inside `Erase` nothing grows: no `append` beyond the capacity, no map insertion, no goroutine.
  The runtime would track and erase every intermediate allocation of a growing value (`runtime/secret` docs).
- MH-4 (builds): the CI builds everything with the experiment and runs the tests of the packages whose secrets go
  through `Erase`, among them a test that a stack buffer written inside `Erase` is gone afterwards and that the same
  buffer written outside is not (`make runtimesecret`, job `runtimesecret`, `internal/erasetest`). Release builds
  for Linux set it (owner, 2026-12-25, OI-284): `scripts/build-release.sh`, the desktop app and both Flatpaks, on
  amd64 and arm64; `go version <binary>` names it. It adds forward secrecy against a later read of the process memory
  (a kernel exploit, a memory image of a suspended machine, swap without encryption), beyond SA-21 (09). The price:
  the experiment carries no compatibility promise, and a defect in its erasure would sit in the garbage collector of
  every client. If a Go release changes or withdraws it, the job `runtimesecret` fails with the toolchain update.
  The Android app is built without it.
- MH-5 (limits): `Erase` does not shorten the life of the secrets the unlocked app keeps on purpose (07 KS-5); it
  removes the copies an operation leaves behind. Copies made outside `Erase` (a caller's own buffers, a key the
  standard library expands into an object created before) and pointers are not covered. Every client process is
  also not dumpable and has no core files (09 SA-21). Locking memory (`mlock`, `MADV_DONTDUMP`) is not used for the
  Go heap: heap objects share pages with others and move between stacks, the limit `RLIMIT_MEMLOCK` (8 MiB by
  default) is far below the heap of an unlocked app, and a non-dumpable process with `RLIMIT_CORE` 0 writes no core
  file anyway. Only memory allocated outside the Go heap for a few fixed-size values may be locked (07 KS-16
  `session_wrap`). Swap is the system's to protect (encrypted swap or zram).
