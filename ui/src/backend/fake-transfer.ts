import type { FakeItem } from './sample';
import type { Leaving, StayReason, TransferMethods, TransferPlan, TransferResult, TransferTarget, TrashPlan, TrashResult } from './transfer-types';
import { BackendError, type VaultSummary } from './types';

/** What the sample transfers need from the FakeBackend. */
export interface TransferHost {
  /** Runs a method of the contract, with its failures and the lock. */
  call: <T>(method: keyof TransferMethods, run: () => T) => Promise<T>;
  live: () => FakeItem[];
  vaults: () => VaultSummary[];
  audience: (vaultId: string) => Pick<TransferTarget, 'owner' | 'ofOrg' | 'readers' | 'machines'>;
  trash: (item: FakeItem) => void;
  copy: (item: FakeItem, vaultId: string) => void;
}

/** In-memory TransferMethods for tests and the preview. */
export class FakeTransfer implements TransferMethods {
  constructor(private readonly host: TransferHost) {}

  private chosen(ids: string[]): FakeItem[] {
    const items = this.host.live().filter((i) => ids.includes(i.detail.id));
    if (items.length === 0) {
      throw new BackendError('not-found');
    }
    return items;
  }

  private writable(vaultId: string): boolean {
    return this.host.vaults().some((v) => v.id === vaultId && v.writable);
  }

  private leaving(items: FakeItem[], stays: (item: FakeItem) => StayReason | '', keep: string[]): Leaving & { going: FakeItem[] } {
    const going = items.filter((i) => stays(i) === '');
    const sources = this.host
      .vaults()
      .map((v) => ({ vaultId: v.id, name: v.name, count: going.filter((i) => i.detail.vaultId === v.id).length }))
      .filter((v) => v.count > 0);
    const losers = sources.flatMap((v) => this.host.audience(v.vaultId).readers.map((r) => r.name));
    return {
      going,
      stays: items.flatMap((i) => {
        const reason = stays(i);
        return reason === '' ? [] : [{ id: i.detail.id, title: i.detail.title, reason }];
      }),
      sources,
      losers: [...new Set(losers)].filter((name) => !keep.includes(name)),
    };
  }

  private target(to: VaultSummary, items: FakeItem[], move: boolean): TransferTarget {
    const who = this.host.audience(to.id);
    const stays = (i: FakeItem): StayReason | '' => {
      if (i.detail.vaultId === to.id) {
        return 'there';
      }
      if (!to.writable || (move && !this.writable(i.detail.vaultId))) {
        return 'read-only';
      }
      return i.detail.type === null ? 'unsupported' : '';
    };
    const { going, ...leaving } = this.leaving(items, stays, who.readers.map((r) => r.name));
    return {
      ...leaving,
      ...who,
      losers: move ? leaving.losers : [],
      vaultId: to.id,
      name: to.name,
      blocked: going.length > 0 ? '' : (leaving.stays.find((i) => i.reason !== 'there')?.reason ?? ''),
      steps: leaving.sources.map((v) => going.filter((i) => i.detail.vaultId === v.vaultId).map((i) => i.detail.id)),
      shown: who.readers.map((r) => r.id),
      emergency: [],
      until: null,
      noReturn: false,
      setup: move ? going.filter((i) => i.detail.type === 'ssh-key').map((i) => ({ kind: 'ssh-key', name: i.detail.title })) : [],
    };
  }

  planTransfer(itemIds: string[], move: boolean): Promise<TransferPlan> {
    return this.host.call('planTransfer', () => {
      const items = this.chosen(itemIds);
      const readOnly = !items.some((i) => this.writable(i.detail.vaultId));
      const others = this.host.vaults().filter((v) => items.some((i) => i.detail.vaultId !== v.id));
      return { readOnly, targets: others.map((v) => this.target(v, items, move && !readOnly)) };
    });
  }

  transferItems(itemIds: string[], vaultId: string, move: boolean, shown: string[]): Promise<TransferResult> {
    return this.host.call('transferItems', () => {
      const items = this.host.live().filter((i) => itemIds.includes(i.detail.id));
      const changed = this.host.audience(vaultId).readers.some((r) => !shown.includes(r.id));
      if (!changed) {
        items.forEach((i) => {
          this.host.copy(i, vaultId);
          if (move) {
            this.host.trash(i);
          }
        });
      }
      return {
        items: itemIds.map((id) => {
          const here = items.some((i) => i.detail.id === id);
          return { id, place: !here ? 'gone' : changed ? 'source' : 'target', open: here && changed };
        }),
        code: changed ? 'changed' : '',
        retry: !changed,
      };
    });
  }

  planTrash(itemIds: string[]): Promise<TrashPlan> {
    return this.host.call('planTrash', () => {
      const { going, ...leaving } = this.leaving(this.chosen(itemIds), (i) => (this.writable(i.detail.vaultId) ? '' : 'read-only'), []);
      return { ...leaving, items: going.map((i) => i.detail.id) };
    });
  }

  trashItems(itemIds: string[]): Promise<TrashResult> {
    return this.host.call('trashItems', () => {
      const items = this.chosen(itemIds);
      const going = items.filter((i) => this.writable(i.detail.vaultId));
      if (going.length === 0) {
        throw new BackendError('invalid', 'vault not writable');
      }
      going.forEach(this.host.trash);
      const kept = items.filter((i) => !going.includes(i));
      return { kept: kept.map(({ detail: { id, title } }) => ({ id, title, code: 'write-lost' })) };
    });
  }
}
