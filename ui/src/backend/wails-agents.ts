import type { AgentApproval, AgentBackend, AgentChoice, AgentDecision, AgentDraft, AgentInfo, WaitingMachine } from './agent-types';
import type { CopyResult } from './types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** AgentBackend over the Wails bindings (spec/23 §5): each method calls the Go method of vaultapp.Bindings. */
export class WailsAgents implements AgentBackend {
  constructor(private readonly call: Call) {}

  list(): Promise<AgentInfo[]> {
    return this.call('GetAgents');
  }
  openWindow(): Promise<string> {
    return this.call('OpenAgentWindow');
  }
  copyCommand(): Promise<CopyResult> {
    return this.call('CopyAgentCommand');
  }
  waiting(): Promise<WaitingMachine[]> {
    return this.call('GetWaitingMachines');
  }
  compare(machineId: string, fingerprint: string): Promise<void> {
    return this.call('CompareAgentMachine', machineId, fingerprint);
  }
  choices(vaultId: string): Promise<AgentChoice[]> {
    return this.call('GetAgentChoices', vaultId);
  }
  save(draft: AgentDraft): Promise<void> {
    return this.call('SaveAgent', draft);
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
