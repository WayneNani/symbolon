/**
 * A strict decoder for the deterministic CBOR of the share-link meta and content (spec/01 §12 EN-1, spec/08 §4).
 * It accepts only what the two schemas need: unsigned integers up to 2^53 - 1, byte strings, UTF-8 text, arrays,
 * maps with text keys in canonical order, and true/false. Everything else is rejected: negative integers, tags,
 * floats, null, undefined, indefinite lengths, non-shortest encodings, unsorted or duplicate keys, invalid UTF-8,
 * nesting deeper than 8 levels and trailing bytes.
 */

export type Value = number | boolean | string | Uint8Array | Value[] | Map<string, Value>;

export class CborError extends Error {
  constructor(message: string) {
    super(`cbor: ${message}`);
    this.name = 'CborError';
  }
}

const maxDepth = 8;
/** ignoreBOM keeps a leading U+FEFF as part of the text: without it the decoder would drop the character. */
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

class Reader {
  pos = 0;
  constructor(readonly b: Uint8Array) {}

  byte(): number {
    const v = this.b[this.pos];
    if (v === undefined) {
      throw new CborError('truncated');
    }
    this.pos++;
    return v;
  }

  bytes(n: number): Uint8Array {
    if (n > this.b.length - this.pos) {
      throw new CborError('truncated');
    }
    const out = this.b.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  /** argument reads the argument of a head with additional information ai, in shortest form only. */
  argument(ai: number): number {
    if (ai < 24) {
      return ai;
    }
    // additional information → [size of the argument in bytes, smallest value that needs this size]
    const formats: Record<number, readonly [number, number]> = { 24: [1, 24], 25: [2, 256], 26: [4, 65536],
      27: [8, 2 ** 32] };
    const format = formats[ai];
    if (format === undefined) {
      throw new CborError('indefinite length or reserved value');
    }
    const [size, min] = format;
    let v = 0;
    for (const x of this.bytes(size)) {
      v = v * 256 + x;
    }
    if (v > Number.MAX_SAFE_INTEGER) {
      throw new CborError('integer too large');
    }
    if (v < min) {
      throw new CborError('not the shortest encoding');
    }
    return v;
  }
}

function item(r: Reader, depth: number): Value {
  if (depth > maxDepth) {
    throw new CborError('nested too deeply');
  }
  const head = r.byte();
  const major = head >> 5;
  const ai = head & 31;
  switch (major) {
    case 0:
      return r.argument(ai);
    case 2:
      return r.bytes(r.argument(ai));
    case 3:
      try {
        return utf8.decode(r.bytes(r.argument(ai)));
      } catch (e) {
        if (e instanceof CborError) {
          throw e;
        }
        throw new CborError('invalid UTF-8');
      }
    case 4: {
      const n = r.argument(ai);
      const out: Value[] = [];
      for (let i = 0; i < n; i++) {
        out.push(item(r, depth + 1));
      }
      return out;
    }
    case 5:
      return map(r, r.argument(ai), depth);
    case 7:
      if (head === 0xf4) {
        return false;
      }
      if (head === 0xf5) {
        return true;
      }
      throw new CborError('unsupported simple value or float');
    default:
      throw new CborError('unsupported major type');
  }
}

function map(r: Reader, n: number, depth: number): Map<string, Value> {
  const out = new Map<string, Value>();
  // Encoded keys as strings of code units 0…255: string order is then bytewise order (RFC 8949 §4.2.1).
  let prev: string | null = null;
  for (let i = 0; i < n; i++) {
    const start = r.pos;
    if (r.b[start] === undefined || r.b[start] >> 5 !== 3) {
      throw new CborError('map key is not text');
    }
    const key = item(r, depth + 1) as string;
    const encoded = String.fromCharCode(...r.b.subarray(start, r.pos));
    if (prev !== null && prev >= encoded) {
      throw new CborError('map keys not in canonical order or duplicated');
    }
    prev = encoded;
    out.set(key, item(r, depth + 1));
  }
  return out;
}

/** decode decodes exactly one CBOR item that fills b completely. */
export function decode(b: Uint8Array): Value {
  const r = new Reader(b);
  const v = item(r, 0);
  if (r.pos !== b.length) {
    throw new CborError('trailing bytes');
  }
  return v;
}

/** fields returns the entries of a map that has exactly the given keys, else throws. */
export function exactMap(v: Value, keys: readonly string[]): Map<string, Value> {
  if (!(v instanceof Map) || v.size !== keys.length || !keys.every((k) => v.has(k))) {
    throw new CborError('unexpected keys');
  }
  return v;
}
