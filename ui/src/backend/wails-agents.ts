import type { AgentApproval, AgentBackend, AgentDecision } from './agent-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** AgentBackend over the Wails bindings (spec/23 §5): each method calls the Go method of vaultapp.Bindings. */
export class WailsAgents implements AgentBackend {
  constructor(private readonly call: Call) {}

  getRequests(): Promise<AgentApproval[]> {
    return this.call('GetAgentRequests');
  }
  answer(id: string, hash: string, decision: AgentDecision): Promise<void> {
    return this.call('AnswerAgentRequest', id, hash, decision);
  }
}
