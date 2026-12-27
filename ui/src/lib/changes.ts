import type { AccountChange } from '../backend/types';
import type { I18n, MessageKey } from '../i18n';

/** A change of the account log as text. */
export function changeText(c: AccountChange, { t }: I18n): string {
  const key = c.type === 'add-authority' ? `alerts.change.add-authority.${c.kind}` : `alerts.change.${c.type}`;
  return t(key as MessageKey, { subject: c.subject });
}

/** Lines with equal neighbours counted ("8× Wiederherstellungscode hinzugefügt"). */
export function counted(texts: readonly string[], { t }: I18n): string[] {
  const lines: { text: string; count: number }[] = [];
  for (const text of texts) {
    const last = lines.at(-1);
    if (last?.text === text) {
      last.count++;
      continue;
    }
    lines.push({ text, count: 1 });
  }
  return lines.map((l) => (l.count === 1 ? l.text : t('alerts.change.count', { count: l.count, text: l.text })));
}
