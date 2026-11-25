import { describe, expect, it } from 'vitest';
import { FakeAgents, sampleAgentRequest } from './fake-agents';
import { BackendError } from './types';

describe('FakeAgents', () => {
  it('serves the queue, records answers and refuses unknown ids and a locked app', async () => {
    let locked = false;
    const r = sampleAgentRequest(0);
    const agents = new FakeAgents([r], () => locked);
    await expect(agents.getRequest()).resolves.toEqual(r);
    await expect(agents.answer('nope', 'deny')).rejects.toEqual(new BackendError('not-found'));
    await agents.answer(r.id, 'approve');
    expect(agents.answers).toEqual([{ id: r.id, decision: 'approve' }]);
    await expect(agents.getRequest()).resolves.toBeNull();
    locked = true;
    await expect(agents.getRequest()).rejects.toEqual(new BackendError('locked'));
    await expect(agents.answer(r.id, 'deny')).rejects.toEqual(new BackendError('locked'));
  });
});
