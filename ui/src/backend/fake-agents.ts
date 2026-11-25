import type { AgentApproval, AgentBackend, AgentDecision } from './agent-types';
import { BackendError } from './types';

/** A sample request for the preview and the tests. */
export function sampleAgentRequest(now: number): AgentApproval {
  return {
    id: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    agent: 'claude-ci',
    secret: 'Forgejo token',
    field: '',
    handle: 'forgejo',
    destination: 'api.forgejo.example.org',
    mode: 'proxy',
    windowSeconds: 300,
    purpose: 'Release-Tag v1.4.0 pushen',
    requestedAt: new Date(now - 5_000).toISOString(),
  };
}

/** AgentBackend with a queue of open requests; answers are recorded, nothing is released. */
export class FakeAgents implements AgentBackend {
  /** Every answer given. */
  readonly answers: { id: string; decision: AgentDecision }[] = [];

  constructor(
    private readonly queue: AgentApproval[],
    private readonly locked: () => boolean,
  ) {}

  /** Test hook: a new request arrives. */
  push(request: AgentApproval): void {
    this.queue.push(request);
  }

  getRequest(): Promise<AgentApproval | null> {
    if (this.locked()) {
      return Promise.reject(new BackendError('locked'));
    }
    return Promise.resolve(this.queue[0] ?? null);
  }

  answer(id: string, decision: AgentDecision): Promise<void> {
    if (this.locked()) {
      return Promise.reject(new BackendError('locked'));
    }
    const index = this.queue.findIndex((r) => r.id === id);
    if (index < 0) {
      return Promise.reject(new BackendError('not-found'));
    }
    this.queue.splice(index, 1);
    this.answers.push({ id, decision });
    return Promise.resolve();
  }
}
