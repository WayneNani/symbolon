import { describe, expect, it } from 'vitest';
import { pickTag, suggest, suggestTags } from './suggest';
import { parseTags } from './tags';

describe('suggest', () => {
  it('finds names by a part of them, in any case, but not the one that is complete', () => {
    expect(suggest(['YubiKey A', 'YubiKey B', 'Handy'], ' yubikey')).toEqual(['YubiKey A', 'YubiKey B']);
    expect(suggest(['YubiKey A', 'YubiKey B'], 'YubiKey A ')).toEqual([]);
    expect(suggest(['1', '2', '3', '4', '5', '6', '7'], '')).toEqual(['1', '2', '3', '4', '5', '6']);
  });
});

describe('suggestTags', () => {
  it('completes the last tag and leaves out those that are there', () => {
    const names = ['Arbeit', 'Server', 'Finanzen', 'a, b'];
    expect(suggestTags(names, '')).toEqual(['Arbeit', 'Server', 'Finanzen']);
    expect(suggestTags(names, 'Arbeit, ')).toEqual(['Server', 'Finanzen']);
    expect(suggestTags(names, 'Arbeit, FIN')).toEqual(['Finanzen']);
  });

  it('puts the tag in the place of what was typed', () => {
    expect(pickTag('Arbeit , Fin', 'Finanzen')).toBe('Arbeit, Finanzen, ');
    expect(pickTag('', 'Arbeit')).toBe('Arbeit, ');
    expect(parseTags(pickTag('Arbeit, Fin', 'Finanzen'), [])).toEqual(['Arbeit', 'Finanzen']);
  });
});
