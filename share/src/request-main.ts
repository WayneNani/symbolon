/** Entry point of the submitter page of request links: wires the browser into start (spec/18 §8). */
import { start, type Deps } from './request/page';

/** browserDeps hands the page exactly the browser APIs it may use (no clipboard: the page writes nothing there). */
export function browserDeps(): Deps {
  return {
    hash: location.hash,
    clearHash: () => { history.replaceState(null, '', location.pathname + location.search); },
    origin: location.origin,
    subtle: crypto.subtle,
    fetch: (url, init) => fetch(url, init),
  };
}

const root = document.getElementById('app');
if (root !== null) {
  start(root, browserDeps());
}
