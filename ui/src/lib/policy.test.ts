import { describe, expect, it } from 'vitest';
import keys from '../backend/policy-keys.json';
import { createI18n, de } from '../i18n';
import { settingLabels, settingName, settingText } from './policy';

const { t } = createI18n(de);

describe('policy settings', () => {
  it('has a label for every setting of the table in core/logs, and for no other', () => {
    expect([...settingLabels.keys()]).toEqual(keys);
  });

  it('shows a setting without a label by its key, and values it does not know as they are', () => {
    const setting = { key: 'require_x', known: true, old: 'a', new: 'b', changed: true };
    expect(settingName(t, setting)).toBe('require_x');
    expect(settingName(t, { ...setting, known: false })).toBe('require_x (dieser Version unbekannt)');
    expect(settingText(t, setting)).toBe('a → b');
    expect(settingText(t, { key: 'share_links', known: true, old: 'allow', new: 'some', changed: true })).toBe('erlaubt → some');
    expect(settingText(t, { key: 'export', known: true, old: 'true', new: 'true', changed: false })).toBe('ja');
    expect(settingText(t, { key: 'idp.group', known: true, old: 'g', new: null, changed: true })).toBe('g → keine');
  });
});
