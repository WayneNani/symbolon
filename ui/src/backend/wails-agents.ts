import type { AgentApproval, AgentBackend, AgentChoice, AgentDecision, AgentDraft, AgentInfo, BrokerInfo, BrokerVault, WaitingMachine } from './agent-types';
import type { CopyResult } from './types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** AgentBackend over the Wails bindings (spec/23 §5): each method calls the Go method of vaultapp.Bindings. */
export class WailsAgents implements AgentBackend {
  constructor(private readonly call: Call) {}

  list(): Promise<AgentInfo[]> {
    return this.call('GetAgents');
  }
  openWindow(broker: boolean): Promise<string> {
    return this.call('OpenAgentWindow', broker);
  }
  copyCommand(broker: boolean): Promise<CopyResult> {
    return this.call('CopyAgentCommand', broker);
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
  brokers(): Promise<BrokerInfo[]> {
    return this.call('GetBrokers');
  }
  brokerVaults(): Promise<BrokerVault[]> {
    return this.call('GetBrokerVaults');
  }
  saveBroker(vaultId: string): Promise<void> {
    return this.call('SaveBroker', vaultId);
  }
  removeBroker(machineId: string): Promise<void> {
    return this.call('RemoveBroker', machineId);
  }
  getRequests(): Promise<AgentApproval[]> {
    return this.call('GetAgentRequests');
  }
  answer(id: string, hash: string, decision: AgentDecision): Promise<void> {
    return this.call('AnswerAgentRequest', id, hash, decision);
  }
}
