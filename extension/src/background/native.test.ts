import { describe, expect, it } from 'vitest';
import { AppError } from '../protocol/channel';
import { b64 } from '../protocol/bytes';
import { ProtocolError } from '../protocol/wire';
import type { Port } from './api';
import { PortChannel } from './native';

function fakePort() {
  let onMessage: (m: unknown) => void = () => undefined;
  let onDisconnect: () => void = () => undefined;
  let disconnected = 0;
  const port: Port & { sent: unknown[] } = {
    sent: [],
    postMessage(m) {
      this.sent.push(m);
    },
    onMessage: { addListener: (l) => (onMessage = l) },
    onDisconnect: { addListener: (l) => (onDisconnect = l) },
    disconnect: () => {
      disconnected++;
    },
  };
  return { port, disconnected: () => disconnected, message: (m: unknown) => { onMessage(m); }, disconnect: () => { onDisconnect(); } };
}

const ok = { t: 'hello-ok', nonce: b64(new Uint8Array(32)) };

describe('PortChannel', () => {
  it('queues messages for receive and waiters for messages', async () => {
    const f = fakePort();
    const ch = new PortChannel(f.port);
    f.message(ok);
    expect((await ch.receive()).t).toBe('hello-ok');
    const next = ch.receive();
    f.message(ok);
    expect((await next).t).toBe('hello-ok');
    ch.send({ t: 'hello', id: new Uint8Array(16), nonce: new Uint8Array(32) });
    expect(f.port.sent).toHaveLength(1);
    expect(ch.closed).toBe(false);
  });

  it('fails on a message outside the schema and on disconnect', async () => {
    const f = fakePort();
    const ch = new PortChannel(f.port);
    const waiting = ch.receive();
    f.message({ t: 'nope' });
    await expect(waiting).rejects.toBeInstanceOf(ProtocolError);
    await expect(ch.receive()).rejects.toBeInstanceOf(ProtocolError);
    ch.send({ t: 'hello', id: new Uint8Array(16), nonce: new Uint8Array(32) });
    expect(f.port.sent).toHaveLength(0);
    f.disconnect();
    await expect(ch.receive()).rejects.toBeInstanceOf(ProtocolError);
  });

  it('accepts nothing more after a message outside the schema', async () => {
    const f = fakePort();
    const ch = new PortChannel(f.port);
    f.message(ok);
    f.message({ t: 'nope' });
    f.message(ok);
    expect((await ch.receive()).t).toBe('hello-ok');
    await expect(ch.receive()).rejects.toBeInstanceOf(ProtocolError);
  });

  it('tells a host that never answered (no-app) from one that closed', async () => {
    const f = fakePort();
    const ch = new PortChannel(f.port);
    f.disconnect();
    await expect(ch.receive()).rejects.toEqual(new AppError('no-app'));
    const g = fakePort();
    const ch2 = new PortChannel(g.port);
    g.message(ok);
    g.disconnect();
    await ch2.receive();
    await expect(ch2.receive()).rejects.toEqual(new AppError('closed'));
    const h = fakePort();
    const ch3 = new PortChannel(h.port);
    ch3.close();
    expect(h.disconnected()).toBe(1);
    expect(ch3.closed).toBe(true);
  });
});
