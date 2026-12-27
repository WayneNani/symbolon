import type {
  SshAgentBackend,
  SshAgentStatus,
  SshConfirmation,
  SshDecision,
  SshKeyInfo,
  SshKeySettings,
  SshKind,
  SshLogEntry,
} from './ssh-types';
import type { CopyResult } from './types';

/** The event the Go side emits when the SSH agent's dialog changes (desktop/runtime.go). */
export const SSH_EVENT = 'symbolon:ssh';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;
type EventsOn = (name: string, callback: (...data: unknown[]) => void) => () => void;

/** SshAgentBackend over the Wails bindings: each method calls the Go method of vaultapp.Bindings. */
export class WailsSsh implements SshAgentBackend {
  constructor(
    private readonly call: Call,
    private readonly events: EventsOn,
  ) {}

  getAgent(): Promise<SshAgentStatus> {
    return this.call('GetSshAgent');
  }
  setAgentEnabled(enabled: boolean): Promise<void> {
    return this.call('SetSshAgentEnabled', enabled);
  }
  getKey(itemId: string): Promise<SshKeyInfo> {
    return this.call('GetSshKey', itemId);
  }
  setKey(itemId: string, settings: SshKeySettings): Promise<void> {
    return this.call('SetSshKey', itemId, settings);
  }
  copyPublicKey(itemId: string): Promise<CopyResult> {
    return this.call('CopySshPublicKey', itemId);
  }
  generateKey(vaultId: string, title: string, comment: string, kind: SshKind): Promise<string> {
    return this.call('GenerateSshKey', vaultId, title, comment, kind);
  }
  saveKey(itemId: string, pin: string): Promise<boolean> {
    return this.call('SaveSshKey', itemId, pin);
  }
  setUpGitSigning(itemId: string, fingerprint: string): Promise<CopyResult> {
    return this.call('SetUpSshGitSigning', itemId, fingerprint);
  }
  getLog(): Promise<SshLogEntry[]> {
    return this.call('GetSshLog');
  }
  getConfirmation(): Promise<SshConfirmation | null> {
    return this.call('GetSshConfirmation');
  }
  answerConfirmation(id: string, decision: SshDecision): Promise<void> {
    return this.call('AnswerSshConfirmation', id, decision);
  }
  onRequest(listener: () => void): () => void {
    return this.events(SSH_EVENT, () => {
      listener();
    });
  }
}
