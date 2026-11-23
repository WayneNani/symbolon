/** The popup's entry: binds Popup to the background via runtime.sendMessage. Wiring only. */
import type { PopupAnswer, PopupRequest } from '../background/service';
import { Popup } from './popup';

interface Ext {
  runtime: { sendMessage(m: PopupRequest): Promise<PopupAnswer> };
}

const g = globalThis as unknown as { browser?: Ext; chrome: Ext };
const ext = g.browser ?? g.chrome;
const root = document.getElementById('app');
if (root !== null) {
  void new Popup(root, (r) => ext.runtime.sendMessage(r), () => {
    window.close();
  }).load();
}
