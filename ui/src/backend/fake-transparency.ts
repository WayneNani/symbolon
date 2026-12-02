import type { TransparencyBackend, TransparencyView } from './transparency-types';
import { MAX_WITNESSES } from './transparency-types';
import { BackendError } from './types';

const KID = /^[0-9a-f]{64}$/;

/** In-memory TransparencyBackend for tests and the preview (spec/20 §5). */
export class FakeTransparency implements TransparencyBackend {
  /** Test hook: the next call rejects with this code. */
  fail: 'unavailable' | null = null;
  /** Test hook: an accepted alarm is found again by the new scan (the server still lies). */
  lying = false;
  private view: TransparencyView;

  constructor(
    private readonly locked: () => boolean,
    now: number,
  ) {
    this.view = {
      on: true,
      size: 1042,
      witnessed: 1040,
      threshold: 1,
      witnesses: [{ kid: 'a1'.repeat(32), size: 1040, at: new Date(now - 600_000).toISOString(), stale: false }],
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

  setWitnesses(kids: string[], threshold: number): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      const valid =
        kids.every((k) => KID.test(k)) &&
        new Set(kids).size === kids.length &&
        kids.length <= MAX_WITNESSES &&
        threshold <= kids.length &&
        (kids.length === 0 ? threshold === 0 : threshold >= 1);
      if (!valid) {
        throw new BackendError('invalid');
      }
      const old = new Map(this.view.witnesses.map((w) => [w.kid, w]));
      this.view = {
        ...this.view,
        threshold,
        witnesses: kids.map((kid) => old.get(kid) ?? { kid, size: 0, at: null, stale: true }),
      };
      resolve();
    });
  }
}
