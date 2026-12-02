import type { TransparencyBackend, TransparencyView } from './transparency-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** TransparencyBackend over the Wails bindings (OI-203). */
export class WailsTransparency implements TransparencyBackend {
  constructor(private readonly call: Call) {}

  getTransparency(): Promise<TransparencyView> {
    return this.call('GetTransparency');
  }
  setWitnesses(kids: string[], threshold: number): Promise<void> {
    return this.call('SetWitnesses', kids, threshold);
  }
}
