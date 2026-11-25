import type { AutoTypeBackend, AutoTypeResult, AutoTypeStatus, ItemAutoType } from './autotype-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** AutoTypeBackend over the Wails bindings (spec/25). */
export class WailsAutoType implements AutoTypeBackend {
  constructor(private readonly call: Call) {}

  getStatus(): Promise<AutoTypeStatus> {
    return this.call('GetAutoType');
  }
  setEnabled(enabled: boolean): Promise<void> {
    return this.call('SetAutoTypeEnabled', enabled);
  }
  getItem(itemId: string): Promise<ItemAutoType> {
    return this.call('GetItemAutoType', itemId);
  }
  setItem(itemId: string, sequence: string): Promise<void> {
    return this.call('SetItemAutoType', itemId, sequence);
  }
  run(itemId: string): Promise<AutoTypeResult> {
    return this.call('AutoType', itemId);
  }
  cancel(): Promise<void> {
    return this.call('CancelAutoType');
  }
}
