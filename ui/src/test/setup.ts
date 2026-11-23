import { cleanup } from '@testing-library/react';
import { afterEach, beforeEach, vi } from 'vitest';

// jsdom has no canvas; axe-core probes it. Report "no canvas" instead of logging "not implemented".
HTMLCanvasElement.prototype.getContext = (() => null) as typeof HTMLCanvasElement.prototype.getContext;

beforeEach(() => {
  // As in index.html (axe checks the whole document).
  document.title = 'Symbolon';
  document.documentElement.lang = 'de';
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});
