/**
 * The submitted payload (spec/18 §6): { v: 1, values: [text], pad: bytes } in deterministic CBOR (01 §12 EN-1), one
 * NFC value per field in form order, padded with zero bytes to a multiple of 256 bytes. The encoder writes exactly
 * this shape; the map keys are in canonical order (encoded key bytes: "v" < "pad" < "values").
 */
import { maxPayload, maxValue, padBlock, RequestError } from './link';

function head(major: number, n: number): number[] {
  if (n < 24) {
    return [(major << 5) | n];
  }
  if (n < 256) {
    return [(major << 5) | 24, n];
  }
  return [(major << 5) | 25, n >> 8, n & 0xff];
}

const encoder = new TextEncoder();

function encodeWith(values: Uint8Array[], pad: number): Uint8Array<ArrayBuffer> {
  const out: number[] = [0xa3, 0x61, 0x76, 0x01, 0x63, 0x70, 0x61, 0x64, ...head(2, pad), ...new Array<number>(pad).fill(0),
    0x66, ...encoder.encode('values'), ...head(4, values.length)];
  for (const v of values) {
    out.push(...head(3, v.length), ...v);
  }
  return new Uint8Array(out);
}

/** encodePayload normalises the values to NFC and returns the padded payload for a form of n fields. */
export function encodePayload(values: string[], n: number): Uint8Array<ArrayBuffer> {
  if (values.length !== n) {
    throw new RequestError('payload');
  }
  const bytes = values.map((v) => encoder.encode(v.normalize('NFC')));
  if (bytes.some((b) => b.length > maxValue)) {
    throw new RequestError('payload');
  }
  const bare = encodeWith(bytes, 0).length;
  let pad = 0;
  while ((bare - 1 + head(2, pad).length + pad) % padBlock !== 0) {
    pad++;
  }
  const out = encodeWith(bytes, pad);
  if (out.length > maxPayload) {
    throw new RequestError('payload');
  }
  return out;
}
