import { describe, expect, it } from 'vitest';
import { hostOf, secretOf } from './agentform';

describe('the agent form', () => {
  it('takes the host of a pasted address', () => {
    expect(['api.github.com', 'https://API.github.com/x?y=1', 'https://git.example.org:8443/', 'https://'].map(hostOf)).toEqual([
      'api.github.com',
      'api.github.com',
      'git.example.org:8443',
      'https://',
    ]);
  });

  it('makes a handle of the title that no other secret has', () => {
    const choice = (title: string) => ({ itemId: 'i', title, fields: [{ name: '', short: false }], totp: false, foreign: false, brokerId: '', broker: '', role: null });
    const first = secretOf(choice('Größe: Übung!'), []);
    const second = secretOf(choice('Größe  Übung'), [first]);
    const third = secretOf(choice('Größe Übung'), [first, { ...second, handle: 'anders' }]);
    expect([first, second, third, secretOf(choice('…'), [])].map((s) => s.handle)).toEqual(['groesse-uebung', 'groesse-uebung-2', 'groesse-uebung-3', 'secret']);
    expect(secretOf(choice(`${'a'.repeat(39)} b`), []).handle).toBe('a'.repeat(39));
  });
});
