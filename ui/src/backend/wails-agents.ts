import type { AgentApproval, AgentBackend, AgentDecision } from './agent-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** AgentBackend over the Wails bindings (spec/23 §5): each method calls the Go method of vaultapp.Bindings. */
export class WailsAgents implements AgentBackend {
  constructor(private readonly call: Call) {}

  getRequest(): Promise<AgentApproval | null> {
    return this.call('GetAgentRequest');
  }
  answer(id: string, hash: string, decision: AgentDecision): Promise<void> {
    return this.call('AnswerAgentRequest', id, hash, decision);
  }
}
