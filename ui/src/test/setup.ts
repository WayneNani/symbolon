import { cleanup } from '@testing-library/react';
import { afterEach, beforeEach, expect, vi } from 'vitest';
import { unknownKeys } from './texts';

// The app shows "unknown" for a text key that does not exist (createI18n). In a test that is a mistake.
vi.mock('../i18n/de', async (original) => {
  const { de } = await original<typeof import('../i18n/de')>();
  return {
    de: new Proxy(de, {
      get: (texts, key) => {
        if (!(key in texts)) {
          unknownKeys.push(String(key));
        }
        return Reflect.get(texts, key) as unknown;
      },
    }),
  };
});

// jsdom has no canvas; axe-core probes it. Report "no canvas" instead of logging "not implemented".
HTMLCanvasElement.prototype.getContext = (() => null) as typeof HTMLCanvasElement.prototype.getContext;

// jsdom has no layout, so nothing to scroll to.
Element.prototype.scrollIntoView = () => undefined;

beforeEach(() => {
  // As in index.html (axe checks the whole document).
  document.title = 'Symbolon';
  document.documentElement.lang = 'de';
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  expect(unknownKeys.splice(0)).toEqual([]);
});
