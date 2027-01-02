/** The popup's entry: binds Popup to the background via runtime.sendMessage. Wiring only. */
import type { PopupAnswer, PopupRequest } from '../background/service';
import { permission } from '../passkey/hosts';
import { Popup } from './popup';

interface Ext {
  runtime: { sendMessage(m: PopupRequest): Promise<PopupAnswer> };
  permissions: { request(p: { origins: string[] }): Promise<boolean>; remove(p: { origins: string[] }): Promise<boolean> };
}

const g = globalThis as unknown as { browser?: Ext; chrome: Ext };
const ext = g.browser ?? g.chrome;
const root = document.getElementById('app');
if (root !== null) {
  void new Popup(root, (r) => ext.runtime.sendMessage(r), () => {
    window.close();
  }, {
    request: (host) => ext.permissions.request(permission(host)),
    remove: (host) => ext.permissions.remove(permission(host)),
  }).load();
}
