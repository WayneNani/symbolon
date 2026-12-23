import { describe, expect, it } from 'vitest';
import { parseTags, tagText } from './tags';

describe('parseTags', () => {
  it('splits at commas and drops empty parts', () => {
    expect(parseTags(' x ,, y,', [])).toEqual(['x', 'y']);
    expect(parseTags('', [])).toEqual([]);
    expect(parseTags('', ['a, b'])).toEqual([]);
  });

  it('returns the stored tags for their own text', () => {
    const stored = ['Müller, GmbH', ' x', 'b'];
    expect(parseTags(tagText(stored), stored)).toBe(stored);
  });

  it('keeps a stored tag with a comma while its text is there as a whole', () => {
    const stored = ['Müller, GmbH', 'b', 'c'];
    expect(parseTags(`${tagText(stored)}, neu`, stored)).toEqual([...stored, 'neu']);
    expect(parseTags('neu,Müller,GmbH', stored)).toEqual(['neu', 'Müller, GmbH']);
    expect(parseTags('Müller, b', stored)).toEqual(['Müller', 'b']);
    expect(parseTags('GmbH, Müller', stored)).toEqual(['GmbH', 'Müller']);
  });

  it('takes the longest stored tag first and each one once', () => {
    expect(parseTags('a, b, c, a, b, a, x', ['a, b', 'a, b, c', 'a'])).toEqual(['a, b, c', 'a, b', 'a', 'x']);
    expect(parseTags('a,b,a,b', ['a, b'])).toEqual(['a, b', 'a', 'b']);
  });
});
