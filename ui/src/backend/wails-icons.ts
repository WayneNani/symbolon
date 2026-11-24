import type { IconBackend, IconSettings } from './icon-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** IconBackend over the Wails bindings: each method calls the Go method of vaultapp.Bindings (spec/19 IC-12). */
export class WailsIcons implements IconBackend {
  constructor(private readonly call: Call) {}

  getSettings(): Promise<IconSettings> {
    return this.call('GetIconSettings');
  }
  setSettings(settings: IconSettings): Promise<void> {
    return this.call('SetIconSettings', settings);
  }
  getItemIcons(itemIds: string[]): Promise<Record<string, string>> {
    return this.call('GetItemIcons', itemIds);
  }
  refresh(): Promise<number> {
    return this.call('RefreshIcons');
  }
}
