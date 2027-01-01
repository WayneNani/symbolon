import type { AgentApproval, AgentBackend, AgentChoice, AgentDecision, AgentDraft, AgentInfo, BrokerInfo, BrokerVault, WaitingMachine } from './agent-types';
import { BackendError, type BackendErrorCode, type CopyResult } from './types';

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

/** The sample agents of the preview and the tests. */
export function sampleAgents(now: number): AgentInfo[] {
  const day = 86_400_000;
  const secret = { itemId: '', field: '', totp: false, brokerId: '', ssh: false, plain: false, allow: [] };
  return [
    {
      id: 'agent-ci',
      revision: 'r1',
      name: 'claude-ci',
      fingerprint: 'B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV',
      vault: 'Persönlich',
      vaultId: 'private',
      state: 'active',
      expiresAt: new Date(now + 30 * day).toISOString(),
      secrets: [
        { ...secret, handle: 'db', secret: 'Datenbank', destination: 'db.example.org', plain: true, windowSeconds: 3600, itemId: 'choice-db' },
        {
          ...secret,
          handle: 'forgejo',
          secret: 'Forgejo token',
          destination: 'api.forgejo.example.org',
          windowSeconds: 43_200,
          itemId: 'choice-forgejo',
          allow: [{ methods: ['GET', 'HEAD'], path: '/api/v1/repos/**' }],
        },
      ],
    },
    {
      id: 'agent-old',
      revision: 'r1',
      name: 'alter-laptop',
      fingerprint: 'M2PD-Q8VT-4KXR-J7WN-3CZG-9FHB-5YAE',
      vault: 'Persönlich',
      vaultId: 'private',
      state: 'revoked',
      expiresAt: '',
      secrets: [{ ...secret, handle: 'npm', secret: '', destination: 'npm.example.org', windowSeconds: 300, itemId: 'gone' }],
    },
  ];
}

const programs = (title: string) => ({ title, type: 'api-key', keyType: '', fingerprint: '', line: '' }) as const;

/** The sample broker of the preview and the tests. */
export function sampleBroker(): BrokerInfo {
  return {
    machineId: 'b1',
    fingerprint: 'R7QW-3HXM-Z8KD-5VTN-J2PC-9YFB-4GAE',
    vaultId: 'broker',
    vault: 'Broker',
    items: [programs('policy'), programs('ssh-ca')],
    active: true,
    policyId: 'forgejo',
    valid: true,
    roles: [
      { name: 'diag-web', ssh: true, hosts: ['web-01.example.org'], maxSeconds: 3600 },
      { name: 'gh-issues', ssh: false, hosts: [], maxSeconds: 900 },
    ],
  };
}

/** The command of the fake (example values, no real trust). */
const FAKE_AGENT_COMMAND = 'symbolon machine init --server https://symbolon.example.org --account ich --trust B4NK-7Q2M-XW3C --name agent';

/** AgentBackend with a queue of open requests; answers are recorded, nothing is released. */
export class FakeAgents implements AgentBackend {
  /** Test hook: the machines that wait. */
  machines: WaitingMachine[] = [{ id: 'm1', name: 'build' }];
  /** The fingerprint of every waiting machine. */
  static readonly FINGERPRINT = 'H8RT-4MXC-Z2QB-7NJK-W5PD-3VFA-9GYE';
  /** Test hook: what choices returns. */
  items: AgentChoice[] = [
    { itemId: 'choice-db', title: 'Datenbank', fields: [{ name: '', short: true }], totp: false, foreign: false, brokerId: '', broker: '', role: null },
    { itemId: 'choice-forgejo', title: 'Forgejo token', fields: [{ name: '', short: false }], totp: false, foreign: false, brokerId: '', broker: '', role: null },
    {
      itemId: 'choice-github',
      title: 'GitHub',
      fields: [
        { name: '', short: false },
        { name: 'username', short: true },
        { name: 'Token', short: false },
      ],
      totp: true,
      foreign: false,
      brokerId: '',
      broker: '',
      role: null,
    },
    { itemId: 'choice-npm', title: 'npm von Kim', fields: [{ name: '', short: false }], totp: false, foreign: true, brokerId: '', broker: '', role: null },
    { itemId: 'choice-code', title: 'Zweiter Faktor', fields: [], totp: true, foreign: false, brokerId: '', broker: '', role: null },
    ...sampleBroker().roles.map((role) => ({ itemId: '', title: role.name, fields: [], totp: false, foreign: false, brokerId: 'b1', broker: 'Broker (R7QW-3HXM)', role })),
  ];
  /** Test hook: the brokers, and the vaults one can be given. */
  brokerList: BrokerInfo[] = [sampleBroker()];
  vaults: BrokerVault[] = [
    { vaultId: 'broker', vault: 'Broker', items: sampleBroker().items },
    { vaultId: 'ci', vault: 'CI', items: [] },
  ];
  /** Every draft saved. */
  readonly saved: AgentDraft[] = [];
  /** How often the window was opened, and the command copied. */
  windows = 0;
  copies = 0;
  /** Test hook: the calls that set up an agent reject with this code. */
  failure: BackendErrorCode | null = null;
  /** Every answer given. */
  readonly answers: { id: string; hash: string; decision: AgentDecision }[] = [];

  constructor(
    private readonly queue: AgentApproval[],
    private readonly locked: () => boolean,
    private agents: AgentInfo[] = [],
  ) {}

  list(): Promise<AgentInfo[]> {
    return this.locked() ? Promise.reject(new BackendError('locked')) : Promise.resolve([...this.agents]);
  }

  private setUp<T>(fn: () => T): Promise<T> {
    if (this.failure !== null) {
      return Promise.reject(new BackendError(this.failure));
    }
    return Promise.resolve(fn());
  }

  openWindow(broker: boolean): Promise<string> {
    return this.setUp(() => {
      this.windows += 1;
      return broker ? `sudo -u symbolon-broker sh -c '${FAKE_AGENT_COMMAND}'` : FAKE_AGENT_COMMAND;
    });
  }

  copyCommand(): Promise<CopyResult> {
    return this.setUp(() => {
      this.copies += 1;
      return { clearsAfterSeconds: 30 };
    });
  }

  waiting(): Promise<WaitingMachine[]> {
    return this.setUp(() => [...this.machines]);
  }

  async compare(machineId: string, fingerprint: string): Promise<void> {
    if (!this.machines.some((m) => m.id === machineId)) {
      throw new BackendError('not-found');
    }
    if (fingerprint.toUpperCase() !== FakeAgents.FINGERPRINT) {
      throw new BackendError('invalid');
    }
    await this.setUp(() => undefined);
  }

  choices(): Promise<AgentChoice[]> {
    return this.setUp(() => structuredClone(this.items));
  }

  save(draft: AgentDraft): Promise<void> {
    return this.setUp(() => {
      this.saved.push(draft);
      if (draft.agentId === '') {
        this.machines = [];
      }
    });
  }

  revoke(id: string): Promise<void> {
    this.agents = this.agents.filter((agent) => agent.id !== id);
    return Promise.resolve();
  }

  brokers(): Promise<BrokerInfo[]> {
    return this.setUp(() => [...this.brokerList]);
  }

  brokerVaults(): Promise<BrokerVault[]> {
    return this.setUp(() => [...this.vaults]);
  }

  saveBroker(vaultId: string): Promise<void> {
    return this.setUp(() => {
      this.brokerList = [{ ...sampleBroker(), ...this.vaults.find((v) => v.vaultId === vaultId) }];
      this.machines = [];
    });
  }

  removeBroker(machineId: string): Promise<void> {
    return this.setUp(() => {
      this.brokerList = this.brokerList.filter((b) => b.machineId !== machineId);
    });
  }

  /** Test hook: a new request arrives. */
  push(request: AgentApproval): void {
    this.queue.push(request);
  }

  /** Test hook: the server lists another request under the id of an open one (spec/23 AG-10). */
  replace(request: AgentApproval): void {
    const index = this.queue.findIndex((r) => r.id === request.id);
    this.queue[index] = request;
  }

  getRequests(): Promise<AgentApproval[]> {
    if (this.locked()) {
      return Promise.reject(new BackendError('locked'));
    }
    return Promise.resolve([...this.queue]);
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
