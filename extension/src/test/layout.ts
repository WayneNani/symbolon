/**
 * A layout for jsdom (which has none): boxes come from data-rect="x y width height", the element at a point is the
 * one with the highest data-z (later in the document on a tie) whose box contains it; styles are jsdom's.
 */
import { liveLayout, type Layout } from '../content/forms';

function box(el: Element): { x: number; y: number; width: number; height: number } {
  const r = el.getAttribute('data-rect');
  if (r === null) {
    return { x: 0, y: 0, width: 0, height: 0 };
  }
  const [x = 0, y = 0, width = 0, height = 0] = r.split(' ').map(Number);
  return { x, y, width, height };
}

export function fakeLayout(doc: Document = document): Layout {
  const live = liveLayout(window);
  return {
    rect: box,
    hit: (x, y) => {
      let best: Element | null = null;
      let z = -Infinity;
      for (const el of Array.from(doc.querySelectorAll('[data-rect]'))) {
        const b = box(el);
        const ez = Number(el.getAttribute('data-z') ?? '0');
        if (x >= b.x && x < b.x + b.width && y >= b.y && y < b.y + b.height && ez >= z) {
          best = el;
          z = ez;
        }
      }
      return best;
    },
    style: (el) => live.style(el),
    viewport: () => ({ width: 1000, height: 2000 }),
  };
}

/** Puts a corpus page into the document body. */
export function load(html: string): void {
  document.body.innerHTML = html;
}
