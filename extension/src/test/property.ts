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
