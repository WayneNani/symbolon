/** Entry point of the recipient page: wires the browser into start (spec/08 §6). */
import { start, type Deps } from './page';

/** browserDeps hands the page exactly the browser APIs it may use. */
export function browserDeps(): Deps {
  return {
    hash: location.hash,
    clearHash: () => { history.replaceState(null, '', location.pathname + location.search); },
    origin: location.origin,
    subtle: crypto.subtle,
    fetch: (url, init) => fetch(url, init),
    copy: (text) => navigator.clipboard.writeText(text),
  };
}

const root = document.getElementById('app');
if (root !== null) {
  start(root, browserDeps());
}
