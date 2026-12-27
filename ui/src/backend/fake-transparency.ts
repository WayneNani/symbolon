import type { TransparencyBackend, TransparencyView, WitnessView } from './transparency-types';
import { MAX_WITNESSES } from './transparency-types';
import { BackendError } from './types';

const KEY = /^[^+\s]+\+[0-9a-f]{8}\+[A-Za-z0-9+/]+=*$/;

/** A verifier key for the tests and the preview; the fake reads "PQ" at its start as an ML-DSA-44 key. */
export const fakeKey = (name: string, postQuantum = true): string => `${name}+0a1b2c3d+${postQuantum ? 'PQ' : 'ED'}${'x'.repeat(42)}`;

const witness = (name: string, keys: string[]): WitnessView => ({
  name,
  keys,
  postQuantum: keys.some((k) => k.includes('+PQ')),
  invalid: false,
  size: 0,
  at: null,
  stale: true,
});

/** In-memory TransparencyBackend for tests and the preview (spec/20 §5). */
export class FakeTransparency implements TransparencyBackend {
  /** Test hook: the next call rejects with this code. */
  fail: 'unavailable' | null = null;
  /** Test hook: an accepted alarm is found again by the new scan (the server still lies). */
  lying = false;
  /** Test hook: the generation that the server runs. */
  serverGeneration = 1;
  /** Test hooks: the save dialog is cancelled; the evidence was written. */
  cancelDialogs = false;
  evidenceSaved = false;
  private view: TransparencyView;

  constructor(
    private readonly locked: () => boolean,
    now: number,
  ) {
    this.view = {
      on: true,
      generation: 1,
      size: 1042,
      witnessed: 1040,
      threshold: 1,
      pqLow: false,
      witnesses: [
        { ...witness('w1.example', [fakeKey('w1.example')]), size: 1040, at: new Date(now - 600_000).toISOString(), stale: false },
      ],
      alarm: null,
      conflicts: [],
      ownStale: false,
      own: 'exact',
      problem: null,
    };
  }

  private guard(): void {
    if (this.locked()) {
      throw new BackendError('locked');
    }
    if (this.fail !== null) {
      const code = this.fail;
      this.fail = null;
      throw new BackendError(code);
    }
  }

  /** Test hook: replaces parts of the view. */
  set(view: Partial<TransparencyView>): void {
    this.view = { ...this.view, ...view };
  }

  /** The user's acceptance (TL-7): the view is scanned again; a server that still lies keeps the alarm. */
  accept(): void {
    if (this.lying) {
      throw new BackendError('integrity');
    }
    this.view = {
      ...this.view,
      alarm: null,
      own: 'exact',
      conflicts: this.view.conflicts.map((c) => ({ ...c, acknowledged: true })),
    };
  }

  getTransparency(): Promise<TransparencyView> {
    return new Promise((resolve) => {
      this.guard();
      resolve(structuredClone(this.view));
    });
  }

  confirmGeneration(generation: number): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      if (!(generation > this.view.generation)) {
        throw new BackendError('invalid');
      }
      if (generation !== this.serverGeneration) {
        throw new BackendError('tree-generation');
      }
      this.view = { ...this.view, generation, problem: null };
      resolve();
    });
  }

  saveEvidence(): Promise<boolean> {
    return new Promise((resolve) => {
      this.guard();
      this.evidenceSaved = !this.cancelDialogs;
      resolve(this.evidenceSaved);
    });
  }

  setWitnesses(keys: string[], threshold: number): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      const names = [...new Set(keys.map((k) => k.replace(/\+.*/, '')))];
      const valid =
        keys.every((k) => KEY.test(k)) &&
        new Set(keys).size === keys.length &&
        names.length <= MAX_WITNESSES &&
        threshold <= names.length &&
        (names.length === 0 ? threshold === 0 : threshold >= 1);
      if (!valid) {
        throw new BackendError('invalid');
      }
      const old = new Map(this.view.witnesses.map((w) => [w.name, w]));
      this.view = {
        ...this.view,
        threshold,
        witnesses: names.map((name) => {
          const own = keys.filter((k) => k.startsWith(`${name}+`));
          return { ...(old.get(name) ?? witness(name, own)), keys: own };
        }),
      };
      resolve();
    });
  }
}
