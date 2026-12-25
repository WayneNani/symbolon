/**
 * The extension's side of the pairing (spec/14 §3): commit, reveal, show code_e; complete only after pair-done
 * verifies and the user typed code_a, the code the app shows after the right code_e (BX-12, finding F4).
 */
import { equalBytes, utf8, type Bytes } from './bytes';
import { expect, type Channel } from './channel';
import { codes, commit, generateKeyPair, pairConfirm, pairKey, shared, transcript } from './crypto';

/** A completed pairing: its id and K_pair as a non-extractable HKDF key (BX-40). */
export interface Pairing {
  id: Bytes;
  key: CryptoKey;
}

export class PairingError extends Error {
  /** "code": a wrong code that may be tried again; "confirm": the pairing failed for good. */
  constructor(readonly reason: 'code' | 'confirm') {
    super(`pairing: ${reason}`);
    this.name = 'PairingError';
  }
}

export interface PendingPairing {
  /** The code to type into the app (8 digits). */
  codeE: string;
  /** Completes with the code the app showed; a wrong code may be retried up to three times in all. */
  finish(codeA: string): Promise<Pairing>;
}

const maxTries = 3;

export async function startPairing(subtle: SubtleCrypto, random: (n: number) => Bytes, caller: string, ch: Channel): Promise<PendingPairing> {
  const e = await generateKeyPair(subtle);
  const ne = random(32);
  const c = await commit(subtle, e.publicKey, ne);
  ch.send({ t: 'pair-commit', commit: c });
  const keys = await expect(ch, 'pair-keys');
  ch.send({ t: 'pair-reveal', pk: e.publicKey, nonce: ne });
  const th = await transcript(subtle, caller, c, keys.pk, keys.nonce, e.publicKey, ne);
  const key = await pairKey(subtle, await shared(subtle, e.privateKey, keys.pk), th);
  const { codeE, codeA } = await codes(subtle, th);
  let done: Promise<{ id: Bytes; mac: Bytes }> | null = null;
  let tries = 0;
  return {
    codeE,
    async finish(typed: string): Promise<Pairing> {
      if (tries >= maxTries) {
        throw new PairingError('confirm');
      }
      done ??= expect(ch, 'pair-done');
      const m = await done;
      if (!equalBytes(m.mac, await pairConfirm(subtle, key, m.id, th))) {
        tries = maxTries;
        key.fill(0);
        throw new PairingError('confirm');
      }
      tries++;
      if (!equalBytes(utf8(typed.replace(/\s/g, '')), utf8(codeA))) {
        if (tries >= maxTries) {
          key.fill(0);
          throw new PairingError('confirm');
        }
        throw new PairingError('code');
      }
      const stored = await subtle.importKey('raw', key, 'HKDF', false, ['deriveBits']);
      key.fill(0);
      return { id: m.id, key: stored };
    },
  };
}
