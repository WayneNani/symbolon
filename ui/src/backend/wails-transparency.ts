import type { TransparencyBackend, TransparencyView } from './transparency-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** TransparencyBackend over the Wails bindings (OI-203). */
export class WailsTransparency implements TransparencyBackend {
  constructor(private readonly call: Call) {}

  getTransparency(): Promise<TransparencyView> {
    return this.call('GetTransparency');
  }
  setWitnesses(keys: string[], threshold: number): Promise<void> {
    return this.call('SetWitnesses', keys, threshold);
  }
  confirmGeneration(generation: number): Promise<void> {
    return this.call('ConfirmGeneration', generation);
  }
  saveEvidence(): Promise<boolean> {
    return this.call('SaveTransparencyEvidence');
  }
}
