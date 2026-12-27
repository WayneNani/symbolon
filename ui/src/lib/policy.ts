import type { PolicySetting } from '../backend/types';
import type { I18n } from '../i18n';
import type { MessageKey } from '../i18n/de';

type Translate = I18n['t'];

/**
 * Labels of the policy settings (spec/13 PO-2) and of their fixed values. The backend decides which settings exist and
 * are shown (backend/policy-keys.json, generated from core/logs); a setting without a label here still shows, by key.
 */
export const settingLabels: ReadonlyMap<string, MessageKey> = new Map<string, MessageKey>([
  ['share_links', 'admin.setting.share_links'],
  ['share_link_max_days', 'admin.setting.share_link_max_days'],
  ['share_link_max_views', 'admin.setting.share_link_max_views'],
  ['min_client', 'admin.setting.min_client'],
  ['device_storage', 'admin.setting.device_storage'],
  ['ssh_confirm', 'admin.setting.ssh_confirm'],
  ['breach_check', 'admin.setting.breach_check'],
  ['export', 'admin.setting.export'],
  ['admin_access', 'admin.setting.admin_access'],
  ['icons', 'admin.setting.icons'],
  ['idp.issuer', 'admin.setting.idp.issuer'],
  ['idp.client_id', 'admin.setting.idp.client_id'],
  ['idp.max_age', 'admin.setting.idp.max_age'],
  ['idp.group', 'admin.setting.idp.group'],
  ['optional', 'admin.setting.optional'],
]);

const valueLabels: ReadonlyMap<string, MessageKey> = new Map<string, MessageKey>([
  ['share_links=allow', 'admin.setting.share_links.allow'],
  ['share_links=password', 'admin.setting.share_links.password'],
  ['share_links=forbid', 'admin.setting.share_links.forbid'],
  ['device_storage=any', 'admin.setting.device_storage.any'],
  ['device_storage=hardware', 'admin.setting.device_storage.hardware'],
  ['icons=allow', 'admin.setting.icons.allow'],
  ['icons=forbid', 'admin.setting.icons.forbid'],
  ...['ssh_confirm', 'breach_check', 'export', 'admin_access'].flatMap((key): [string, MessageKey][] => [
    [`${key}=true`, 'admin.yes'],
    [`${key}=false`, 'admin.no'],
  ]),
]);

/** The name of a setting; one this version does not know is named by its key. */
export function settingName(t: Translate, s: PolicySetting): string {
  const label = settingLabels.get(s.key);
  if (label !== undefined) {
    return t(label);
  }
  return s.known ? s.key : t('admin.setting.unknown', { key: s.key });
}

/** The fixed values of a setting; none for one that takes a number or a text. */
export function settingOptions(key: string): string[] {
  return [...valueLabels.keys()].filter((k) => k.startsWith(`${key}=`)).map((k) => k.slice(key.length + 1));
}

/** A value of a setting; a value without a label is shown as the backend gives it. */
export function settingValue(t: Translate, key: string, value: string | null): string {
  if (value === null) {
    return t('admin.setting.none');
  }
  const label = valueLabels.get(`${key}=${value}`);
  return label === undefined ? value : t(label);
}

/** The value of a setting: old and new if it changes. */
export function settingText(t: Translate, s: PolicySetting): string {
  const now = settingValue(t, s.key, s.new);
  return s.changed ? t('admin.setting.change', { old: settingValue(t, s.key, s.old), new: now }) : now;
}
