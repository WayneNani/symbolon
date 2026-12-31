import type {
  BrowserBackend,
  BrowserExtension,
  BrowserPairingAnswer,
  BrowserPairingRequest,
  BrowserReleaseLog,
} from './browser-types';

/** The event the Go side emits when a pairing dialog opens or closes (desktop/runtime.go). */
export const BROWSER_EVENT = 'symbolon:browser';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;
type EventsOn = (name: string, callback: (...data: unknown[]) => void) => () => void;

/** BrowserBackend over the Wails bindings: each method calls the Go method of vaultapp.Bindings. */
export class WailsBrowser implements BrowserBackend {
  constructor(
    private readonly call: Call,
    private readonly events: EventsOn,
  ) {}

  getSetup(): Promise<string> {
    return this.call('BrowserSetup');
  }
  copySetup(): Promise<void> {
    return this.call('CopyBrowserSetup');
  }
  getPairing(): Promise<BrowserPairingRequest | null> {
    return this.call('GetBrowserPairing');
  }
  answerPairing(id: string, code: string): Promise<BrowserPairingAnswer> {
    return this.call('AnswerBrowserPairing', id, code);
  }
  denyPairing(id: string): Promise<void> {
    return this.call('DenyBrowserPairing', id);
  }
  listExtensions(): Promise<BrowserExtension[]> {
    return this.call('ListBrowserExtensions');
  }
  removeExtension(id: string): Promise<void> {
    return this.call('RemoveBrowserExtension', id);
  }
  listReleases(id: string): Promise<BrowserReleaseLog> {
    return this.call('ListBrowserReleases', id);
  }
  onPairing(listener: () => void): () => void {
    return this.events(BROWSER_EVENT, () => {
      listener();
    });
  }
}
