/**
 * Property tests with fast-check (docs/engineering.md, "TypeScript"). Pull requests run a fixed seed and few runs, so
 * the result depends only on the code; the nightly job sets PROPERTY_RUNS and PROPERTY_SEED=random. A failure prints
 * the seed, the path and the shrunk counterexample; `PROPERTY_SEED=<seed> npm test` repeats it.
 */
import fc from 'fast-check';

const env = (globalThis as unknown as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {};
const runs = Number(env['PROPERTY_RUNS'] ?? '100');
const seed = env['PROPERTY_SEED'] ?? '20261223';

fc.configureGlobal({ numRuns: runs, ...(seed === 'random' ? {} : { seed: Number(seed) }) });

/** The runs of a property that costs more (or less) than the average one. */
export function scaled(factor: number): { numRuns: number } {
  return { numRuns: Math.max(1, Math.round(runs * factor)) };
}

/** Byte strings of a length range, on ArrayBuffer as WebCrypto wants them. */
export function bytes(minLength: number, maxLength = minLength): fc.Arbitrary<Uint8Array<ArrayBuffer>> {
  return fc.uint8Array({ minLength, maxLength }).map((b) => new Uint8Array(b));
}

export { fc };

/** Characters that encoders, decoders and DOM code like to treat specially. */
const special = fc.constantFrom('\uFEFF', '\0', '\u2028', '\u202E', 'e\u0301', '\u{1F512}', '\u{10FFFF}', '\uFFFD', '<b>', '&amp;', '$&', '\n');

/** Any Unicode text, with special characters at its beginning and end more often than chance gives them. */
export function text(maxLength: number): fc.Arbitrary<string> {
  const any = fc.string({ unit: 'binary', maxLength });
  return fc.oneof({ weight: 2, arbitrary: any }, { weight: 1, arbitrary: fc.tuple(special, any, special).map((p) => p.join('')) });
}
