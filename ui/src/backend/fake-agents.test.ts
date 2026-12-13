import { describe, expect, it } from 'vitest';
import { FakeAgents, sampleAgentRequest } from './fake-agents';
import { BackendError } from './types';

describe('FakeAgents', () => {
  it('serves the queue, records answers and refuses unknown ids, another request and a locked app', async () => {
    let locked = false;
    const r = sampleAgentRequest(0);
    const agents = new FakeAgents([r], () => locked);
    await expect(agents.getRequests()).resolves.toEqual([r]);
    await expect(agents.answer('nope', r.hash, 'deny')).rejects.toEqual(new BackendError('not-found'));
    await expect(agents.answer(r.id, 'other', 'approve')).rejects.toEqual(new BackendError('integrity'));
    agents.replace({ ...r, hash: 'other' });
    await expect(agents.answer(r.id, r.hash, 'approve')).rejects.toEqual(new BackendError('integrity'));
    await agents.answer(r.id, 'other', 'approve');
    expect(agents.answers).toEqual([{ id: r.id, hash: 'other', decision: 'approve' }]);
    await expect(agents.getRequests()).resolves.toEqual([]);
    locked = true;
    await expect(agents.getRequests()).rejects.toEqual(new BackendError('locked'));
    await expect(agents.answer(r.id, r.hash, 'deny')).rejects.toEqual(new BackendError('locked'));
  });
});
