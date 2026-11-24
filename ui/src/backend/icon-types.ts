/**
 * Website icons of the desktop app (spec/19, AP 3.11): part of the VaultBackend contract as `VaultBackend.icons`.
 * Hosts without it (the extension, the preview without the option) leave it out and the UI shows no icons and no
 * icon settings.
 *
 * Rules for implementations (in addition to types.ts):
 * - Icons are off until the user switches them on and enters the origin of the icon service on this device (IC-5);
 *   the origin never comes from the server, an item, a link or a policy. Switching off deletes the cached icons.
 * - The UI never triggers a request by showing items: `getItemIcons` only reads the cache (IC-8, IC-12); requests
 *   happen in `refresh`, which the backend throttles.
 * - Icons are the backend's own PNG encoding (IC-10) as base64; the UI shows them through `blob:` URLs it creates
 *   itself (CSP `img-src 'self' blob:`), as decoration only (IC-12).
 */

/** The device's icon setting (IC-5). */
export interface IconSettings {
  enabled: boolean;
  /** The origin of the icon service (`https://host[:port]`), "" when off. */
  service: string;
}

export interface IconBackend {
  getSettings(): Promise<IconSettings>;
  /** Rejects with BackendError code "invalid" for an origin that is not https://host[:port]. Switching off deletes cached icons. */
  setSettings(settings: IconSettings): Promise<void>;
  /** Cached icons (base64 PNG, 64x64) of the given items; items without one are absent. Never triggers a request. */
  getItemIcons(itemIds: string[]): Promise<Record<string, string>>;
  /** Background refresh (the backend throttles to once per hour); resolves the number of hosts fetched. */
  refresh(): Promise<number>;
}
