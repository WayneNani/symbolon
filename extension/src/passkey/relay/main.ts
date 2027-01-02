/** The entry of the relay (isolated world, document_start, frame 0). Wiring only. */
import { PORT } from '../messages';
import { relay, type RelayPort } from '../relay';

interface Ext {
  runtime: { connect(info: { name: string }): RelayPort; sendMessage(m: unknown): Promise<unknown> };
}

const g = globalThis as unknown as { browser?: Ext; chrome: Ext };
const ext = g.browser ?? g.chrome;

// Injected once more into an open tab when the user switches the host on again.
const flag = '__symbolonPasskey';
const scope = globalThis as unknown as Record<string, boolean>;
if (scope[flag] !== true) {
  scope[flag] = true;
  relay(window, {
    connect: () => ext.runtime.connect({ name: PORT }),
    capable: () => ext.runtime.sendMessage({ kind: 'passkey-capable' }),
  });
}
