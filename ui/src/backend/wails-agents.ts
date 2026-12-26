import type { AgentApproval, AgentBackend, AgentDecision, AgentInfo } from './agent-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** AgentBackend over the Wails bindings (spec/23 §5): each method calls the Go method of vaultapp.Bindings. */
export class WailsAgents implements AgentBackend {
  constructor(private readonly call: Call) {}

  list(): Promise<AgentInfo[]> {
    return this.call('GetAgents');
  }
  revoke(id: string): Promise<void> {
    return this.call('RevokeAgent', id);
  }
  getRequests(): Promise<AgentApproval[]> {
    return this.call('GetAgentRequests');
  }
  answer(id: string, hash: string, decision: AgentDecision): Promise<void> {
    return this.call('AnswerAgentRequest', id, hash, decision);
  }
}
