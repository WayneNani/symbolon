import type { ConsentBackend, WaitingVault, WaitingVaults } from './consent-types';
import { BackendError, type BackendErrorCode } from './types';

/** An unknown account that shares a vault; ids and the safety number are examples. */
export function sampleWaiting(): WaitingVault[] {
  return [
    {
      id: '3f0c9a7e51d24b8896b7c2e4a1f05d63',
      kind: 'account',
      ownerId: 'b81e6f02c4a94d7fa3365e90d7c21b4a',
      ownerName: '',
      safetyNumber: '51820 33914 70265 18843 96027 41358 22709 86410 05937 67182 39554 10876',
      role: 'read',
      inUse: false,
      name: '',
      problem: null,
    },
  ];
}

/** In-memory ConsentBackend for tests and the preview. */
export class FakeConsent implements ConsentBackend {
  /** Test hook: the next call rejects with this code. */
  fail: BackendErrorCode | null = null;
  /** Vaults per page, as the backend's 20. */
  pageSize = 20;
  /** What the user accepted, with the name, and gave up. */
  readonly accepted: { vaultId: string; name: string }[] = [];
  readonly declined: string[] = [];

  constructor(
    public vaults: WaitingVault[],
    private readonly locked: () => boolean,
  ) {}

  private run<T>(body: () => T): Promise<T> {
    return new Promise((resolve) => {
      if (this.locked()) {
        throw new BackendError('locked');
      }
      if (this.fail !== null) {
        const code = this.fail;
        this.fail = null;
        throw new BackendError(code);
      }
      resolve(body());
    });
  }

  private find(vaultId: string): WaitingVault {
    const vault = this.vaults.find((v) => v.id === vaultId);
    if (vault === undefined) {
      throw new BackendError('not-found');
    }
    return vault;
  }

  /** The numbers of the overview: vaults that wait and are not in use, at most one page. */
  counts(): { waiting: number; moreWaiting: boolean } {
    const n = this.vaults.filter((v) => !v.inUse).length;
    return { waiting: Math.min(n, this.pageSize), moreWaiting: n > this.pageSize };
  }

  getWaitingVaults(after: string): Promise<WaitingVaults> {
    return this.run(() => {
      const from = after === '' ? 0 : this.vaults.findIndex((v) => v.id === after) + 1;
      const vaults = this.vaults.slice(from, from + this.pageSize);
      const more = this.vaults.length > from + this.pageSize;
      return { vaults: structuredClone(vaults), next: more ? (vaults.at(-1)?.id ?? null) : null };
    });
  }

  acceptVaultOwner(vaultId: string, name: string): Promise<void> {
    return this.run(() => {
      const vault = this.find(vaultId);
      if (vault.ownerName === '' && !/^[^\s/@]{1,64}$/u.test(name)) {
        throw new BackendError('invalid');
      }
      this.accepted.push({ vaultId, name });
      this.vaults = this.vaults.filter((v) => v.ownerId !== vault.ownerId);
    });
  }

  declineVault(vaultId: string): Promise<void> {
    return this.run(() => {
      this.find(vaultId);
      this.declined.push(vaultId);
      this.vaults = this.vaults.filter((v) => v.id !== vaultId);
    });
  }
}
