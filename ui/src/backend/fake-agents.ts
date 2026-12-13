import type { AgentApproval, AgentBackend, AgentDecision } from './agent-types';
import { BackendError } from './types';

/** A sample request for the preview and the tests. */
export function sampleAgentRequest(now: number): AgentApproval {
  return {
    id: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    hash: '9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0',
    confirm: 'K7F3-QX9M',
    agent: 'claude-ci',
    agentFingerprint: 'B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV',
    secret: 'Forgejo token',
    field: '',
    handle: 'forgejo',
    destination: 'api.forgejo.example.org',
    mode: 'proxy',
    windowSeconds: 300,
    allow: [
      { methods: ['GET', 'HEAD'], path: '/api/v1/repos/*/issues/**' },
      { methods: ['POST'], path: '/api/v1/repos/me/x/issues/*/comments' },
    ],
    broker: '',
    sshKey: '',
    totp: false,
    purpose: 'Release-Tag v1.4.0 pushen',
    requestedAt: new Date(now - 5_000).toISOString(),
  };
}

/** AgentBackend with a queue of open requests; answers are recorded, nothing is released. */
export class FakeAgents implements AgentBackend {
  /** Every answer given. */
  readonly answers: { id: string; hash: string; decision: AgentDecision }[] = [];

  constructor(
    private readonly queue: AgentApproval[],
    private readonly locked: () => boolean,
  ) {}

  /** Test hook: a new request arrives. */
  push(request: AgentApproval): void {
    this.queue.push(request);
  }

  /** Test hook: the server lists another request under the id of an open one (spec/23 AG-10). */
  replace(request: AgentApproval): void {
    const index = this.queue.findIndex((r) => r.id === request.id);
    this.queue[index] = request;
  }

  getRequest(): Promise<AgentApproval | null> {
    if (this.locked()) {
      return Promise.reject(new BackendError('locked'));
    }
    return Promise.resolve(this.queue[0] ?? null);
  }

  answer(id: string, hash: string, decision: AgentDecision): Promise<void> {
    if (this.locked()) {
      return Promise.reject(new BackendError('locked'));
    }
    const index = this.queue.findIndex((r) => r.id === id);
    const found = this.queue[index];
    if (found === undefined) {
      return Promise.reject(new BackendError('not-found'));
    }
    if (found.hash !== hash) {
      // Another request under the same id than the one shown (spec/23 AG-10): not decided.
      return Promise.reject(new BackendError('integrity'));
    }
    this.queue.splice(index, 1);
    this.answers.push({ id, hash, decision });
    return Promise.resolve();
  }
}
