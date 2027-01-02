/**
 * The message schema shared with Go: core/browserext/testdata/messages.golden holds an example of every outer
 * message, request and answer. The extension must accept every message of the app's direction, produce the same
 * JSON for its own direction and the same requests, and read every answer.
 */
import { describe, expect, it } from 'vitest';
import golden from '../../../core/browserext/testdata/messages.golden?raw';
import { unb64 } from './bytes';
import { AnswerError, candidates, empty, login, parseAnswer, passkeyBegin, passkeyFinish, saved, totp, updated, type Request } from './inner';
import { encodeRequest } from './session';
import { decodeFromApp, encode, type ToApp } from './wire';

const g = JSON.parse(golden) as Record<string, Record<string, string>>;

function b(s: unknown): Uint8Array<ArrayBuffer> {
  return unb64(s as string)!;
}

describe('messages.golden', () => {
  it.each(Object.entries(g['app']!))('reads the app message %s', (_, json) => {
    const v = JSON.parse(json) as unknown;
    expect(decodeFromApp(v).t).toBe((v as { t: string }).t);
  });

  it.each(Object.entries(g['extension']!))('writes the extension message %s', (_, json) => {
    const v = JSON.parse(json) as Record<string, unknown>;
    let m: ToApp;
    switch (v['t']) {
      case 'pair-commit':
        m = { t: 'pair-commit', commit: b(v['commit']) };
        break;
      case 'pair-reveal':
        m = { t: 'pair-reveal', pk: b(v['pk']), nonce: b(v['nonce']) };
        break;
      case 'hello':
        m = { t: 'hello', id: b(v['id']), nonce: b(v['nonce']) };
        break;
      case 'wake':
        m = { t: 'wake' };
        break;
      default:
        m = { t: 'req', c: v['c'] as number, box: b(v['box']) };
    }
    expect(JSON.stringify(encode(m))).toBe(json);
  });

  it.each(Object.entries(g['requests']!))('writes the request %s', (_, json) => {
    const r = JSON.parse(json) as Request;
    expect(JSON.parse(encodeRequest(r))).toEqual(JSON.parse(json));
  });

  it('reads every answer', () => {
    const a = g['answers']!;
    expect(candidates(parseAnswer(a['candidates']!))).toEqual({
      items: [{ id: 'vault:item', title: 'Forgejo', username: 'alex', totp: true }],
      passkey: true,
      verifies: false,
    });
    expect(passkeyBegin(parseAnswer(a['passkey-begin']!))).toEqual({ accepted: true, verifies: false });
    expect(passkeyFinish(parseAnswer(a['passkey-finish']!))).toEqual({ result: 'done', response: '{"id":"AQ"}' });
    expect(login(parseAnswer(a['login']!))).toEqual({ username: 'alex', password: 'pw' });
    expect(totp(parseAnswer(a['totp']!))).toEqual({ code: '123456', validFor: 17 });
    expect(saved(parseAnswer(a['save']!))).toBe('vault:item');
    expect(updated(parseAnswer(a['update']!))).toBe(false);
    expect(() => {
      empty(parseAnswer(a['empty']!));
    }).not.toThrow();
    expect(() => parseAnswer(a['error']!)).toThrow(AnswerError);
  });
});
