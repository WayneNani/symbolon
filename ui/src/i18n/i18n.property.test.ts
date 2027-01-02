import { describe, expect, it } from 'vitest';
import { fc, scaled, text } from '../test/property';
import { createI18n, de, format, type MessageKey, type PluralKey } from '.';

const i18n = createI18n(de);
const keys = Object.keys(de) as MessageKey[];
const placeholders = (template: string): string[] => Array.from(template.matchAll(/\{(\w+)\}/g), (m) => m[1]!).sort();
const plurals = keys.filter((k) => k.endsWith('.one')).map((k) => k.slice(0, -'.one'.length) as PluralKey);

describe('texts (properties)', () => {
  it('insert every value verbatim, also one that looks like a placeholder or a replacement pattern', () => {
    const value = fc.oneof(text(20), fc.constantFrom('{a}', '{b}', '$1', "$'", '$$', '{count}'), fc.integer());
    const literal = text(10).filter((s) => !/[{}]/.test(s));
    fc.assert(
      fc.property(fc.array(fc.tuple(literal, fc.constantFrom('a', 'b', 'c')), { maxLength: 5 }), literal, value, value, (parts, end, a, b) => {
        const template = parts.map(([s, name]) => `${s}{${name}}`).join('') + end;
        const want = parts.map(([s, name]) => s + { a: String(a), b: String(b), c: '{c}' }[name]).join('') + end;
        expect(format(template, { a, b })).toBe(want);
      }),
      scaled(3),
    );
  });

  it('say that nothing was saved in one sentence of its own, which the transfer leaves out', () => {
    const errors = keys.filter((k) => k.startsWith('error.')).map((k) => de[k]);
    expect(errors.filter((s) => s.replace(' Es wurde nichts gespeichert.', '').includes('nichts gespeichert'))).toEqual([]);
  });

  it('name the count or the names in every plural text and leave no placeholder open', () => {
    fc.assert(
      fc.property(fc.constantFrom(...plurals), fc.nat(1000), text(10), (key, count, value) => {
        const names = placeholders(de[`${key}.other` as MessageKey]);
        expect(names.some((n) => n === 'count' || n === 'names')).toBe(true);
        // One may go without saying ("Nach „Familie“ verschieben"); everything else stands in both.
        const other = (list: string[]) => list.filter((n) => n !== 'count');
        expect(other(placeholders(de[`${key}.one` as MessageKey]))).toEqual(other(names));
        const params = Object.fromEntries(names.filter((n) => n !== 'count').map((n) => [n, value]));
        const template = de[`${key}.${count === 1 ? 'one' : 'other'}` as MessageKey];
        expect(i18n.tp(key, count, params)).toBe(
          template.replace(/\{(\w+)\}/g, (_, n: string) => (n === 'count' ? String(count) : value)),
        );
      }),
      scaled(3),
    );
  });
});

describe('times and sizes (properties)', () => {
  const unitSeconds: Record<string, number> = { Minute: 60, Stunde: 3600, Tag: 86_400, Woche: 7 * 86_400, Monat: 30 * 86_400, Jahr: 365 * 86_400 };
  /** The seconds a relative text stands for, with its sign; words like "gestern" by table. */
  const secondsOf = (s: string): number => {
    const words: Record<string, number> = {
      jetzt: 0, gestern: -86_400, vorgestern: -2 * 86_400, morgen: 86_400, übermorgen: 2 * 86_400,
      'letzte Woche': -unitSeconds['Woche']!, 'nächste Woche': unitSeconds['Woche']!, 'letzten Monat': -unitSeconds['Monat']!,
      'nächsten Monat': unitSeconds['Monat']!, 'letztes Jahr': -unitSeconds['Jahr']!, 'nächstes Jahr': unitSeconds['Jahr']!,
    };
    if (Object.hasOwn(words, s)) {
      return words[s]!;
    }
    const m = /^(vor|in) ([\d.]+) (Minute|Stunde|Tag|Woche|Monat|Jahr)/.exec(s);
    expect(m, s).not.toBeNull();
    return (m![1] === 'vor' ? -1 : 1) * Number(m![2]!.replaceAll('.', '')) * unitSeconds[m![3]!]!;
  };

  it('a relative time points in the right direction and never claims more time than has passed', () => {
    const now = Date.parse('2026-11-20T12:00:00Z');
    const span = fc.oneof(fc.integer({ min: -200, max: 200 }), fc.integer({ min: -200_000, max: 200_000 }), fc.integer({ min: -2e9, max: 2e9 }));
    fc.assert(
      fc.property(span, (seconds) => {
        const shown = secondsOf(i18n.relative(new Date(now + seconds * 1000).toISOString(), now));
        expect(Math.abs(shown)).toBeLessThanOrEqual(Math.abs(seconds));
        // The largest fitting unit, truncated: more than half of the time is named, or it is under a minute.
        expect(Math.abs(shown) > Math.abs(seconds) / 2 ? Math.sign(shown) : 0).toBe(Math.abs(seconds) < 60 ? 0 : Math.sign(seconds));
      }),
      scaled(5),
    );
  });

  it('a file size is within its rounding of the real one', () => {
    const factor: Record<string, number> = { Byte: 1, kB: 1e3, MB: 1e6, GB: 1e9 };
    fc.assert(
      fc.property(fc.oneof(fc.constantFrom(999, 1e3, 999_999, 1e6, 999_999_999, 1e9), fc.nat(3000), fc.nat(5_000_000), fc.nat({ max: 2 ** 31 - 1 }), fc.integer({ min: 0, max: 9e12 })), (size) => {
        const m = /^([\d.]+)(?:,(\d))?\s(Byte|kB|MB|GB)$/.exec(i18n.size(size));
        expect(m).not.toBeNull();
        const f = factor[m![3]!]!;
        const shown = Number(`${m![1]!.replaceAll('.', '')}.${m![2] ?? '0'}`) * f;
        expect(Math.abs(shown - size)).toBeLessThanOrEqual(f === 1 ? 0 : f * 0.0501);
        expect(size >= f || size === 0).toBe(true);
        expect(size < 1000 * f || f === 1e9).toBe(true);
      }),
      scaled(5),
    );
  });
});
