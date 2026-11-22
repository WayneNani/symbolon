import type { Platform } from '../backend/types';
import type { I18n } from '../i18n';

interface ModifierEvent {
  metaKey: boolean;
  ctrlKey: boolean;
}

/** The primary shortcut modifier: ⌘ on macOS, Ctrl elsewhere. */
export function hasMod(event: ModifierEvent, platform: Platform): boolean {
  return platform === 'mac' ? event.metaKey : event.ctrlKey;
}

/** Display label of a shortcut, e.g. "⌘K" or "Strg+K". */
export function shortcutLabel(key: string, platform: Platform, t: I18n['t']): string {
  const mod = platform === 'mac' ? t('shortcut.mod.mac') : t('shortcut.mod.other');
  return `${mod}${key}`;
}
