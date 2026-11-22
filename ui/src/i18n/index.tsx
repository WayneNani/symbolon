import { createContext, useContext, useMemo, type ReactNode } from 'react';
import { de, type MessageKey, type Messages } from './de';

export type { MessageKey, Messages } from './de';
export { de } from './de';

type Params = Readonly<Record<string, string | number>>;

/** Keys that have ".one" and ".other" forms, without the suffix. */
export type PluralKey = MessageKey extends infer K
  ? K extends `${infer Base}.other`
    ? Base
    : never
  : never;

export interface I18n {
  locale: string;
  t: (key: MessageKey, params?: Params) => string;
  tp: (key: PluralKey, count: number, params?: Params) => string;
  /** Relative time like "vor 2 Stunden" for an ISO timestamp, relative to `now` (ms). */
  relative: (iso: string, now: number) => string;
}

/** Replaces {name} placeholders; unknown placeholders stay visible so they are noticed. */
export function format(template: string, params: Params = {}): string {
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined ? match : String(value);
  });
}

const units: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 365 * 86_400],
  ['month', 30 * 86_400],
  ['week', 7 * 86_400],
  ['day', 86_400],
  ['hour', 3600],
  ['minute', 60],
];

export function createI18n(messages: Messages): I18n {
  const locale = messages['meta.locale'];
  const plural = new Intl.PluralRules(locale);
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' });
  const t = (key: MessageKey, params?: Params) => format(messages[key], params);
  return {
    locale,
    t,
    tp: (key, count, params) => {
      const form = plural.select(count) === 'one' ? 'one' : 'other';
      return t(`${key}.${form}` as MessageKey, { count, ...params });
    },
    relative: (iso, now) => {
      const seconds = Math.round((Date.parse(iso) - now) / 1000);
      for (const [unit, size] of units) {
        if (Math.abs(seconds) >= size) {
          return rtf.format(Math.trunc(seconds / size), unit);
        }
      }
      return rtf.format(0, 'second');
    },
  };
}

const I18nContext = createContext<I18n>(createI18n(de));

export function I18nProvider({ messages, children }: { messages: Messages; children: ReactNode }) {
  const value = useMemo(() => createI18n(messages), [messages]);
  return <I18nContext value={value}>{children}</I18nContext>;
}

export function useI18n(): I18n {
  return useContext(I18nContext);
}
