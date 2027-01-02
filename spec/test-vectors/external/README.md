# External test vectors

Subsets of third-party vectors that `core/crypto` runs through its own layers (`core/crypto/external_vectors_test.go`,
OI-302): bundle parsing (01 §7 BV-2…BV-4), the A9 seed slots, the hybrid `Verify` (01 §6), `hpkeOpen` (01 §8), the
AES-GCM setting of CAEAD-GCM (01 §4), the Encrypt-then-MAC tag of the Bitwarden import and `HKDFExpand`. The bare
primitives are checked with the unchanged Wycheproof files in `core/crypto/testdata/wycheproof/`
(`wycheproof_test.go`); those five files (Ed25519, X25519, XChaCha20-Poly1305, HKDF-SHA256, ML-DSA-87 verify) are
byte-identical at the commit below. Tests read only these files, never the network. `c2sp/` holds signed checkpoints for
`core/tlog`, described in its own section at the end.

The subsets were cut with a small script from the downloaded originals: tests and groups not listed below are
dropped, fields the tests do not read are removed, everything else (tcId, comment, flags, result, the hex values) is
copied unchanged. Each file names its source and its subset in the fields `source` and `subset`.

`w3c/` holds the WebAuthn examples for `core/webauthn`, also described at the end.

## Sources

| Source | Commit | Licence |
|---|---|---|
| [C2SP/wycheproof](https://github.com/C2SP/wycheproof), `testvectors_v1/` | `cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14) | Apache License 2.0 (`LICENSE` of the repository) |
| [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server), `gen-val/json-files/` | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01) | NIST software notice (below) |

SHA-256 of the original files:

```
985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7  wycheproof aes_gcm_test.json
2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f  wycheproof hmac_sha256_test.json
4818d8d0590ecc24038accd489000e0fb8b93e85e445d0c66ee0d27492bdf072  wycheproof hpke_mlkem768_decrypt_test.json
ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3  wycheproof ecdh_secp384r1_ecpoint_test.json
da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e  wycheproof mlkem_1024_encaps_test.json
cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5  wycheproof mlkem_1024_keygen_seed_test.json
d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c  ACVP ML-DSA-keyGen-FIPS204/internalProjection.json
4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a  ACVP ML-DSA-sigVer-FIPS204/internalProjection.json
42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055  ACVP ML-KEM-encapDecap-FIPS203/internalProjection.json
1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713  ACVP ML-KEM-keyGen-FIPS203/internalProjection.json
```

## Files

| File | Subset | Test, layer |
|---|---|---|
| `wycheproof/mlkem_1024_encaps_ek.json` | 158 of 269: every invalid key (16 ModulusOverflow, 100 not reduced, 20 wrong lengths), round-3 seeds 0–9, up to 3 of every other valid kind ("Rho" matrices, zero secret or error); only `ek` | TestExternalMLKEMKeyCheck: ParseBundle, BV-4 |
| `wycheproof/ecdh_secp384r1_ecpoint_public.json` | 60 of 790: every case that is not valid (16 InvalidCurveAttack, 2 encodings, 1 compressed), up to 10 of every other flag; only `public` | TestExternalP384InBundle: ParseBundle, BV-4 |
| `wycheproof/mlkem_1024_keygen_seed.json` | tcId 1–10, without `dk` | TestExternalSeedLayout: `seed[64:128]` = d ‖ z |
| `wycheproof/hpke_mlkem768_chacha20poly1305.json` | the HKDF-SHA256/ChaCha20Poly1305 group (44 cases), without `pkRm`, `ikmE`; the wrapper does not depend on the KEM, and the file for ML-KEM-1024 has only HKDF-SHA384 with AES-256-GCM | TestExternalHPKEOpen: `hpkeOpen` |
| `wycheproof/aes_gcm_256_96_128.json` | the group with 256-bit key, 96-bit nonce, 128-bit tag (66 cases) | TestExternalAESGCM: `newGCM` of CAEAD-GCM |
| `wycheproof/hmac_sha256_test.json` | unchanged (174 cases) | TestExternalHMAC: `encThenMAC`, `EqualMAC`, `EncThenMACOpen` |
| `acvp/ml-kem-1024-keygen.json` | vsId 42, ML-KEM-1024 (25 cases); `d`, `z`, `ek` | TestExternalSeedLayout |
| `acvp/ml-kem-1024-ekcheck.json` | ML-KEM-1024 `encapsulationKeyCheck` (10 cases) | TestExternalMLKEMKeyCheck |
| `acvp/ml-dsa-87-keygen.json` | ML-DSA-87 (25 cases); `seed`, `pk` | TestExternalSeedLayout: `seed[32:64]` = ξ |
| `acvp/ml-dsa-87-sigver.json` | ML-DSA-87, external interface, pure (15 cases) | TestExternalMLDSAInBundle: ParseBundle (BV-3) and `verifyMLDSA` with the parsed key |

Not taken over: `chacha20_poly1305_test.json` (the IETF AEAD is used only inside `crypto/hpke`; its HPKE use is covered
by the HPKE cases), the other ML-KEM files (decapsulation is covered through HPKE), `mldsa_87_sign_*` and ACVP sigGen
(`Sign` is hedged by design, 01 §6, and never imports an expanded private key), Wycheproof's HPKE files for X25519 and
the pure ML-KEM suites with AES-GCM (not suites of Symbolon), and ACVP's internal ML-DSA interface and external μ (not
reachable through `crypto/mldsa`). There are no Wycheproof or ACVP vectors for MLKEM1024-P384; `hpke.json` (OI-265) covers it.

## How "acceptable" and lax cases are handled

| Family | Cases | Symbolon | Spec |
|---|---|---|---|
| P-384 (bundle `kem`, last 97 bytes) | points off the curve, wrong encodings | rejected | BV-4 |
| | compressed point ("acceptable") | rejected: a second encoding would be a second bundle, with another kid, of the same key | BV-4 |
| Ed25519 (bundle `sig_ed`) | small-order keys ("acceptable" in Wycheproof) | rejected | BV-2, A5 |
| | mixed-order keys, cofactorless verification ("acceptable") | either outcome; Go's verification is cofactorless | SG-2 |
| | S + L in an otherwise valid hybrid signature | rejected (canonical S) | SG-2 |
| ML-DSA-87 | public key with t1 = 0 (`ZeroPublicKey`) | accepted: a valid encoding; forging under it is easy, but only the key holder can put it in its own bundle | BV-3 |
| | hint padding not zero, hint indices out of order | rejected (strict HintBitUnpack) | SG-3 |
| ML-KEM-1024 | modulus overflow, unreduced coefficients, wrong lengths | rejected | BV-1, BV-4 |
| | keys from a zero secret or zero error ("Zero secret and error", valid; an all-zero key passes the FIPS 203 check as well) | accepted, like any key the holder chose; P-384 still contributes to the shared secret | BV-4 |
| HPKE (`hpkeOpen`) | 1024-byte `info` ("acceptable", LongInfo) | accepted: `hpkeOpen` has no own limit, and every info of Symbolon is short and fixed by the caller | 01 §8 |
| | every invalid case (wrong enc length, info, aad, tag, truncation, other recipient) | `ErrAuth` | 01 §8 |
| HMAC-SHA256 (Encrypt-then-MAC) | correctly truncated tags ("valid" in groups with smaller tag sizes) | rejected: only the full 32-byte tag counts | Bitwarden EncString type 2 |
| AES-GCM, HKDF | invalid tags, sizes above 255·32 | rejected | 01 §4, 01 §2 |

## NIST notice (ACVP-Server)

The ACVP files are NIST-developed software. Within the United States it is not subject to copyright (17 U.S.C. §105).
The subsets here are modified works: fields and test cases were removed as described above. The notice of the
repository, kept intact as it asks:

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the
> software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create
> derivative works of the software or any portion of the software, and you may copy and distribute such
> modifications or works. Modified works should carry a notice stating that you changed the software and should note
> the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and
> Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN
> FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS
> FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE
> OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT
> WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT
> LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you
> assume all risks associated with its use, including but not limited to the risks and costs of program errors,
> compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or
> interruption of operation. This software is not intended to be used in any situation where a failure could cause
> risk of injury or damage to property. The software developed by NIST employees is not subject to copyright
> protection within the United States.

Changes: 2026-12-21 and 2026-12-28, test groups of other parameter sets and fields not read by the tests removed.

## Wycheproof (Apache License 2.0)

Copyright the Wycheproof authors. Licensed under the Apache License, Version 2.0; a copy is at
<https://www.apache.org/licenses/LICENSE-2.0> and in the root `LICENSE` of this repository. The subsets are modified
(test cases and fields removed, 2026-12-21 and 2026-12-28); `hmac_sha256_test.json` is unchanged.

## C2SP checkpoints (`c2sp/`, 20 §2)

Signed notes of other implementations and of the specifications, run by `TestExternalNotes` (`core/tlog`). A case has the
expected `origin`, the verifier key `vkey`, the `note` and a `result`: `valid` (parses, encodes to the same bytes, and the
line of the key verifies with the time `time`, 0 if absent), `malformed` (`ParseNote` refuses it) or `noKey` (parses; the
source gives no key).

| File | Source | Licence | Cases |
|---|---|---|---|
| `spec_examples.json` | [C2SP/C2SP](https://github.com/C2SP/C2SP) commit `036496465e60816d209d67dbf550e5f3d7c79d81` (2026-12-04), `signed-note.md`, `tlog-checkpoint.md` | CC BY 4.0, the C2SP authors | 2: the example verifier key (its note is no checkpoint) and the example checkpoint |
| `torchwood_litewitness.json` | [filippo.io/torchwood](https://github.com/FiloSottile/torchwood) v0.11.0, `cmd/litewitness/testdata/` | BSD-3-Clause (below) | 8: Sigsum log notes, ML-DSA-44 notes with time 0, a sum.golang.org note |
| `reference_signers.json` | signed by `golang.org/x/mod` v0.44.0 and `github.com/transparency-dev/formats` v0.1.1 with test keys: `go test -C tools/notediff -run TestVectors -write` (signs with the current time, so a new run differs) | none needed: output of our own run | 5: every key type each library signs, the empty tree with the largest time |

The notes and keys are copied unchanged; the fields `comment`, `origin`, `result` and `time` are ours. Three torchwood
cases are refused by design: the size "five" (malformed there too), a note whose signature has non-canonical base64
(CP-3; litewitness refuses its signature instead) and the note of sum.golang.org, whose origin has spaces and is not its
key's name (CP-3, LK-1). SHA-256 of the original files:

```
bd9bf002294385e0cf3c79aac74b193a3831ccc7b32073fb00baa727653816ae  C2SP signed-note.md
528317ad4dabb0568a1c20728b74fdab6fbad99749cc2fb089e8fe92c8ddf00e  C2SP tlog-checkpoint.md
200107b7010a9baf34e077036312b660d1a2ff70c401ad8afa7f3deee79e94aa  torchwood litewitness.txt
b38a7287204f1cb182646e96763ce17337e9b16087e5586d92ae43a184a2f5c7  torchwood mldsawitness.txt
9fad74b8ff4884a4f367e47d197a05c69d4dc873e9205501892bf1f67ae65b6f  torchwood mldsa.txt
0523fe2e16c1e2cfc9a27997602c4c1d47159626567dac19c22317f9f7cf04ca  torchwood sumdb.txt
```

Licence of torchwood:

> Copyright 2009 The Go Authors
> Copyright 2023 The Torchwood Authors
>
> Redistribution and use in source and binary forms, with or without
> modification, are permitted provided that the following conditions are
> met:
>
>    * Redistributions of source code must retain the above copyright
> notice, this list of conditions and the following disclaimer.
>    * Redistributions in binary form must reproduce the above
> copyright notice, this list of conditions and the following disclaimer
> in the documentation and/or other materials provided with the
> distribution.
>    * Neither the name of Google LLC nor the names of its
> contributors may be used to endorse or promote products derived from
> this software without specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
> "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
> LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
> A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
> OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
> SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
> LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
> DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
> THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
> (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
> OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## WebAuthn Level 3 (`w3c/`, 29)

`webauthn-l3.json` holds three of the examples in §16 of
[Web Authentication Level 3](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/) (W3C Recommendation, 2026-08-25): ES256
without attestation (16.2), ES256 with a credential id of 1023 bytes (16.6) and Ed25519 (16.11). `TestVectorsWebAuthn`
(`core/webauthn`) builds the same client data byte for byte, and the same authenticator data and attestation object
where the flags are ones we use; the Ed25519 signature is equal too. Only the fields the test reads are taken, the
values are unchanged. Copyright © 2026 World Wide Web Consortium, used under the
[W3C Software and Document License](https://www.w3.org/copyright/software-license/).
