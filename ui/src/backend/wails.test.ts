import { describe, expect, it, vi } from 'vitest';
import methods from './desktop-methods.json';
import { BackendError, errorCode, type ItemDraft, type VaultBackend } from './types';
import {
  BROKEN_EVENT,
  BROWSER_EVENT,
  codeOf,
  connect,
  DESKTOP_METHODS,
  LOCK_EVENT,
  SSH_EVENT,
  SYNCED_EVENT,
  TOUCH_EVENT,
  wailsBackend,
  type Area,
  type AreaBackend,
  type Bound,
  type EventsOn,
  type Subscription,
} from './wails';

/** A fake of the Wails globals: every bound method records its call and resolves with its name. */
function fakeBound(): { bound: Bound; calls: [string, unknown[]][] } {
  const calls: [string, unknown[]][] = [];
  const bound: Bound = {};
  for (const name of methods) {
    bound[name] = (...args: unknown[]) => {
      calls.push([name, args]);
      return Promise.resolve(name);
    };
  }
  return { bound, calls };
}

const noEvents: EventsOn = () => () => undefined;

type Case = [goName: string, args: unknown[]];
/** One case for each method of B but its subscriptions: a method without one is a compile error. */
type Cases<B> = Record<Exclude<keyof B, Subscription<B>>, Case>;

/** The methods of VaultBackend itself: the Go method each one calls and the arguments it passes through. */
const methodsOfVault: Cases<Omit<VaultBackend, Area>> = {
  getAppInfo: ['GetAppInfo', []],
  getSetup: ['GetSetup', []],
  pairingQR: ['PairingQR', ['0000-0000']],
  startPairing: ['StartPairing', [{ server: 'https://s', handle: 'h', deviceName: 'd', rpId: '' }]],
  awaitPairing: ['AwaitPairing', []],
  cancelPairing: ['CancelPairing', []],
  getSyncStatus: ['GetSyncStatus', []],
  syncNow: ['SyncNow', []],
  getLockState: ['GetLockState', []],
  unlock: ['Unlock', []],
  lock: ['Lock', []],
  getOverview: ['GetOverview', []],
  listItems: ['ListItems', [{ scope: { kind: 'all' }, text: '', filter: 'all' }]],
  getItem: ['GetItem', ['i']],
  revealField: ['RevealField', ['i', 'f']],
  copyField: ['CopyField', ['i', 'f']],
  getTotpCode: ['GetTotpCode', ['i']],
  copyTotpCode: ['CopyTotpCode', ['i']],
  openUrl: ['OpenUrl', ['i', 2]],
  setFavorites: ['SetFavorites', [['i'], true]],
  generatePassword: ['GeneratePassword', []],
  createItem: ['CreateItem', ['v', { type: 'note' }]],
  updateItem: ['UpdateItem', ['i', { type: 'note' }]],
  saveToPersonal: ['SaveToPersonal', ['i', { type: 'note' }]],
  addAttachment: ['AddAttachment', ['i']],
  saveAttachment: ['SaveAttachment', ['i', 'a']],
  removeAttachment: ['RemoveAttachment', ['i', 'a']],
  removePasskey: ['RemovePasskey', ['i']],
  listTrash: ['ListTrash', []],
  planTransfer: ['PlanTransfer', [['i'], true]],
  transferItems: ['TransferItems', [['i'], 'v', true, ['a']]],
  planTrash: ['PlanTrash', [['i']]],
  trashItems: ['TrashItems', [['i']]],
  restoreItem: ['RestoreItem', ['i']],
  purgeItem: ['PurgeItem', ['i']],
  getHistory: ['GetHistory', ['i']],
  getDiff: ['GetDiff', ['i', 0, 1]],
  revealDiffValue: ['RevealDiffValue', ['i', 0, 1, 'e']],
  restoreVersion: ['RestoreVersion', ['i', 1]],
  getVersionAttachments: ['GetVersionAttachments', ['i', 1]],
  saveVersionAttachment: ['SaveVersionAttachment', ['i', 1, 'a']],
  getSecurityReport: ['GetSecurityReport', []],
  getSignInPlaces: ['GetSignInPlaces', []],
  getAlerts: ['GetAlerts', []],
  resolveAlert: ['ResolveAlert', ['a', 'acknowledge']],
  getBrokenChain: ['GetBrokenChain', []],
  answerBrokenChain: ['AnswerBrokenChain', ['1', true]],
};

/** The same for the methods of its areas. The Go names are written out: they check the rule and the table of wails.ts. */
const methodsOfAreas: { [A in Area]: Cases<AreaBackend<A>> } = {
  ssh: {
    getAgent: ['GetSshAgent', []],
    setAgentEnabled: ['SetSshAgentEnabled', [false]],
    getKey: ['GetSshKey', ['i']],
    setKey: ['SetSshKey', ['i', { load: 'always', lifetimeMinutes: 60, onDemand: true }]],
    copyPublicKey: ['CopySshPublicKey', ['i']],
    generateKey: ['GenerateSshKey', ['v', 'GitHub', 'laptop', 'ed25519']],
    saveKey: ['SaveSshKey', ['i', '1234']],
    setUpGitSigning: ['SetUpSshGitSigning', ['i', 'SHA256:x']],
    getLog: ['GetSshLog', []],
    getConfirmation: ['GetSshConfirmation', []],
    answerConfirmation: ['AnswerSshConfirmation', ['1', 'deny']],
  },
  browser: {
    getPairing: ['GetBrowserPairing', []],
    answerPairing: ['AnswerBrowserPairing', ['1', '12345678']],
    denyPairing: ['DenyBrowserPairing', ['1']],
    listExtensions: ['ListBrowserExtensions', []],
    getSetup: ['BrowserSetup', []],
    copySetup: ['CopyBrowserSetup', []],
    removeExtension: ['RemoveBrowserExtension', ['ab']],
    listReleases: ['ListBrowserReleases', ['ab']],
    getPasskey: ['GetPasskeyPrompt', []],
    confirmPasskey: ['ConfirmPasskey', ['1', 'i', 'c', '1234']],
    savePasskey: ['SavePasskey', ['1', 'v', '']],
    dismissPasskey: ['DismissPasskey', ['1', 'elsewhere']],
  },
  icons: {
    getSettings: ['GetIconSettings', []],
    setSettings: ['SetIconSettings', [{ enabled: true, service: 'https://icons.example.org' }]],
    getItemIcons: ['GetItemIcons', [['a', 'b']]],
    refresh: ['RefreshIcons', []],
  },
  admin: {
    listOrgs: ['ListOrgs', []],
    getOrgAdmin: ['GetOrgAdmin', ['o']],
    approveProposal: ['ApproveProposal', ['o', 'p']],
    withdrawProposal: ['WithdrawProposal', ['o', 'p', true]],
    releaseOrg: ['ReleaseOrg', ['o']],
    createOrg: ['CreateOrg', ['Familie']],
    joinOrg: ['JoinOrg', ['symbolon-org:a', 'Familie']],
    invite: ['InviteMember', ['o']],
    copyInvitation: ['CopyInvitation', ['symbolon-org:a']],
    meetApplicant: ['MeetApplicant', ['o', 'a']],
    admit: ['AdmitMember', ['o', 'a', 'Familie', '1 2']],
    setRole: ['SetMemberRole', ['o', 'a', 'admin']],
    removeMember: ['RemoveMember', ['o', 'a']],
    previewOffboard: ['PreviewOffboard', ['o', 'a']],
    offboard: ['OffboardMember', ['o', 'a']],
    setGroup: ['SetOrgGroup', ['o', '', 'Familie', ['a'], []]],
    previewPolicy: ['PreviewOrgPolicy', ['o', { export: 'false' }]],
    proposePolicy: ['ProposeOrgPolicy', ['o']],
    setThreshold: ['SetOrgThreshold', ['o', 2]],
    grantVaultAdmins: ['GrantVaultAdmins', ['o']],
    compareDirectory: ['CompareDirectory', ['o', { names: 'mia', url: '', group: '', token: '' }]],
    resetIdP: ['ResetIdPAccount', ['o', 'a']],
  },
  links: {
    listRequestLinks: ['ListRequestLinks', []],
    createRequestLink: ['CreateRequestLink', [{ purpose: 'p' }]],
    revokeRequestLink: ['RevokeRequestLink', ['r']],
    getRequestInbox: ['GetRequestInbox', []],
    revealSubmissionValue: ['RevealSubmissionValue', ['r', 1, 0]],
    acceptSubmission: ['AcceptSubmission', ['r', 1, null]],
    discardSubmission: ['DiscardSubmission', ['r', 1]],
    listShareLinks: ['ListShareLinks', []],
    createShareLink: ['CreateShareLink', ['i', { urls: true }]],
    revokeShareLink: ['RevokeShareLink', ['s']],
  },
  settings: {
    getSettings: ['GetSettings', []],
    setSettings: ['SetSettings', [{ idleLockMinutes: 5 }]],
    getRemovalPlan: ['GetRemovalPlan', ['d']],
    renameDevice: ['RenameDevice', ['d', 'n']],
    removeDevice: ['RemoveDevice', ['d']],
    expectPairing: ['ExpectPairing', []],
    receivePairing: ['ReceivePairing', ['c']],
    approvePairing: ['ApprovePairing', ['a']],
    declinePairing: ['DeclinePairing', []],
  },
  securityKey: {
    getSecurityKey: ['GetSecurityKey', []],
    unlockWithSecurityKey: ['UnlockWithSecurityKey', ['1234']],
    enrollSecurityKey: ['EnrollSecurityKey', ['']],
    removeSecurityKey: ['RemoveSecurityKey', ['id']],
    renameSecurityKey: ['RenameSecurityKey', ['id', 'n']],
    removeKeyStoreCopy: ['RemoveKeyStoreCopy', ['1234']],
    registerKeyAuthority: ['RegisterKeyAuthority', ['1234', 'YubiKey 5 Series', ['a'], true]],
    declineKeyAuthority: ['DeclineKeyAuthority', ['id']],
    readKeyPasskeys: ['ReadKeyPasskeys', ['1234', 'YubiKey A']],
    setKeyPasskey: ['SetKeyPasskey', ['item', 'YubiKey A', true]],
  },
  agents: {
    list: ['GetAgents', []],
    openWindow: ['OpenAgentWindow', [true]],
    copyCommand: ['CopyAgentCommand', [true]],
    waiting: ['GetWaitingMachines', []],
    compare: ['CompareAgentMachine', ['m', 'ABCD']],
    choices: ['GetAgentChoices', ['v']],
    save: ['SaveAgent', [{ agentId: '', name: 'build', vaultId: 'v', expiresDays: 30, secrets: [] }]],
    revoke: ['RevokeAgent', ['i1']],
    brokers: ['GetBrokers', []],
    brokerVaults: ['GetBrokerVaults', []],
    saveBroker: ['SaveBroker', ['v']],
    removeBroker: ['RemoveBroker', ['m']],
    getRequests: ['GetAgentRequests', []],
    answer: ['AnswerAgentRequest', ['r', 'h', 'approve']],
  },
  autoType: {
    getStatus: ['GetAutoType', []],
    setEnabled: ['SetAutoTypeEnabled', [true]],
    getItem: ['GetItemAutoType', ['i']],
    setItem: ['SetItemAutoType', ['i', '{PASSWORD}']],
    run: ['AutoType', ['i']],
    cancel: ['CancelAutoType', []],
  },
  account: {
    newRecoveryCodes: ['NewRecoveryCodes', []],
    confirmRecoveryCodes: ['ConfirmRecoveryCodes', ['c']],
    discardRecoveryCodes: ['DiscardRecoveryCodes', []],
    startNewState: ['StartNewState', []],
    startAccount: ['StartAccount', [{ server: 's' }]],
    confirmAccount: ['ConfirmAccount', ['c']],
    beginKeySetup: ['BeginKeySetup', [{ server: 's' }, true]],
    enrollSetupKey: ['EnrollSetupKey', ['1234']],
    nameSetupKey: ['NameSetupKey', ['k', 'n']],
    removeSetupKey: ['RemoveSetupKey', ['k']],
    finishKeySetup: ['FinishKeySetup', []],
    beginKeyPairing: ['BeginKeyPairing', [{ server: 's', rpId: 'r' }, false]],
    startKeyPairing: ['StartKeyPairing', []],
    startRecovery: ['StartRecovery', [{ server: 's' }]],
    recoverWithKeys: ['RecoverWithKeys', [true]],
    finishRecovery: ['FinishRecovery', ['c', null]],
    beginKeySignIn: ['BeginKeySignIn', [{ server: 's', rpId: 'r' }, true]],
    finishKeySignIn: ['FinishKeySignIn', ['1234']],
    cancelSetup: ['CancelSetup', []],
    startConfirmation: ['StartConfirmation', []],
    awaitConfirmation: ['AwaitConfirmation', []],
    cancelConfirmation: ['CancelConfirmation', []],
    getAccountHistory: ['GetAccountHistory', []],
    confirmByHistory: ['ConfirmByHistory', ['h', 'exact']],
    getConfirmationRequest: ['GetConfirmationRequest', ['c']],
    approveConfirmation: ['ApproveConfirmation', ['c', 'd']],
    getAccount: ['GetAccount', []],
    deleteAccount: ['DeleteAccount', ['alice']],
  },
  transparency: {
    getTransparency: ['GetTransparency', []],
    setWitnesses: ['SetWitnesses', [['ab'], 1]],
    confirmGeneration: ['ConfirmGeneration', [2]],
    saveEvidence: ['SaveTransparencyEvidence', []],
  },
  forks: {
    getAccountFork: ['GetAccountFork', []],
    acceptAccountFork: ['AcceptAccountFork', []],
    resolveAccountFork: ['ResolveAccountFork', ['code', ['a']]],
    reupload: ['Reupload', []],
    getLogFork: ['GetLogFork', ['fork:vault:v']],
    acceptLogFork: ['AcceptLogFork', ['fork:vault:v']],
    resolveLogFork: ['ResolveLogFork', ['fork:vault:v']],
  },
  importer: {
    chooseImportFile: ['ChooseImportFile', []],
    importPreview: ['ImportPreview', [{ format: 'auto', vaultId: 'v', password: null, allowDuplicates: false, confirmKdf: false }]],
    importCommit: ['ImportCommit', []],
    cancelImport: ['CancelImport', []],
  },
  consent: {
    getWaitingVaults: ['GetWaitingVaults', ['v']],
    acceptVaultOwner: ['AcceptVaultOwner', ['v', 'bob']],
  },
  contacts: {
    listContacts: ['ListContacts', []],
    addContact: ['AddContact', ['bob']],
    verifyContact: ['VerifyContact', ['a', '1 2']],
    checkContact: ['CheckContact', ['a']],
    acceptKeyChange: ['AcceptKeyChange', ['a', '1 2']],
    acceptContactResolution: ['AcceptContactResolution', ['a', 'h']],
  },
  sharing: {
    createVault: ['CreateVault', ['Haus', 'shared', '']],
    getAccess: ['GetVaultAccess', ['v']],
    share: ['ShareVault', ['v', 'a', 'read', '']],
    shareWithGroup: ['ShareVaultWithGroup', ['v', 'o', 'g', ['a'], 'write']],
    previewRemoval: ['PreviewUnshare', ['v', ['a']]],
    remove: ['UnshareVault', ['v', ['a']]],
    getReads: ['GetVaultReads', ['v']],
    setUpEmergencyAccess: ['SetUpBreakGlass', ['v', 'a', 'read', 3600, 14_400]],
    endEmergencyAccess: ['EndBreakGlass', ['v', 'a']],
    requestAccess: ['RequestAccess', ['v', 'read', '', 'Umzug', false]],
    getOwnRequests: ['GetOwnAccessRequests', []],
    grantRequest: ['GrantRequest', ['v', 'r', 'h', 'read', '']],
    denyRequest: ['DenyRequest', ['v', 'r']],
    getVaultRelease: ['GetVaultRelease', ['waits:v']],
    releaseVault: ['ReleaseVault', ['waits:v']],
  },
  tpm: {
    getTPM: ['GetTPM', []],
    unlockWithPIN: ['UnlockWithPIN', ['1234']],
  },
  idp: {
    listIdPOrgs: ['ListIdPOrgs', []],
    idpLogin: ['IdPLogin', ['org']],
    cancelIdPLogin: ['CancelIdPLogin', []],
  },
  exporter: {
    exportData: ['ExportData', ['csv', ['v'], '1234']],
  },
  emergency: {
    getEmergency: ['GetEmergency', []],
    setupEmergency: ['SetupEmergency', [['a', 'b'], 2, 14]],
    finishEmergency: ['FinishEmergency', []],
    revokeEmergency: ['RevokeEmergency', []],
    requestEmergency: ['RequestEmergency', ['a']],
    approveEmergency: ['ApproveEmergency', ['r', 'h']],
    openEmergency: ['OpenEmergency', ['r', 'robin', null]],
    switchAccount: ['SwitchAccount', ['a']],
    removeAccount: ['RemoveAccount', ['a']],
  },
};

/** All of them, a method of an area as "area.method". */
const cases: [name: string, goName: string, args: unknown[]][] = [
  ...Object.entries(methodsOfVault).map(([method, c]): (typeof cases)[number] => [method, ...c]),
  ...Object.entries(methodsOfAreas).flatMap(([area, methods]) =>
    Object.entries<Case>(methods).map(([method, c]): (typeof cases)[number] => [`${area}.${method}`, ...c]),
  ),
];

describe('WailsBackend', () => {
  it('covers exactly the Go binding surface', () => {
    expect(cases.map(([, goName]) => goName).sort()).toEqual([...DESKTOP_METHODS].sort());
  });

  it('follows browser pairing events', () => {
    const { bound } = fakeBound();
    let handler: (...data: unknown[]) => void = () => undefined;
    const off = vi.fn();
    const events: EventsOn = (name, cb) => {
      expect(name).toBe(BROWSER_EVENT);
      handler = cb;
      return off;
    };
    const listener = vi.fn();
    const unsubscribe = connect(bound, events).browser.onPairing(listener);
    handler('x');
    expect(listener).toHaveBeenCalledTimes(1);
    unsubscribe();
    expect(off).toHaveBeenCalled();
  });

  it('follows the touches a security key waits for', () => {
    const { bound } = fakeBound();
    let callback: (...data: unknown[]) => void = () => undefined;
    const off = vi.fn();
    const events: EventsOn = (name, cb) => {
      expect(name).toBe(TOUCH_EVENT);
      callback = cb;
      return off;
    };
    const listener = vi.fn();
    const unsubscribe = connect(bound, events).securityKey.onTouch(listener);
    callback(2);
    callback(0);
    expect(listener.mock.calls).toEqual([[2], [0]]);
    unsubscribe();
    expect(off).toHaveBeenCalledOnce();
  });

  it('follows SSH events', () => {
    const { bound } = fakeBound();
    let handler: (...data: unknown[]) => void = () => undefined;
    const off = vi.fn();
    const events: EventsOn = (name, cb) => {
      expect(name).toBe(SSH_EVENT);
      handler = cb;
      return off;
    };
    const listener = vi.fn();
    const unsubscribe = connect(bound, events).ssh.onRequest(listener);
    handler();
    handler('anything');
    expect(listener).toHaveBeenCalledTimes(2);
    unsubscribe();
    expect(off).toHaveBeenCalled();
  });

  it.each(cases)('%s calls %s with its arguments', async (name, goName, args) => {
    const { bound, calls } = fakeBound();
    const backend = connect(bound, noEvents);
    const [method = '', area] = name.split('.').reverse();
    const owner = (area === undefined ? backend : backend[area as Area]) as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(owner[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it('sends Go an argument for what the caller leaves out', async () => {
    const { bound, calls } = fakeBound();
    const backend = connect(bound, noEvents);
    await backend.saveToPersonal(null, { type: 'note' } as ItemDraft);
    await backend.account.finishRecovery('c');
    await backend.account.finishRecovery('c', '1234');
    expect(calls).toEqual([
      ['SaveToPersonal', ['', { type: 'note' }]],
      ['FinishRecovery', ['c', null]],
      ['FinishRecovery', ['c', '1234']],
    ]);
  });

  it('maps Go error codes and nothing else', async () => {
    const { bound } = fakeBound();
    bound['GetItem'] = () => Promise.reject(new Error('not-found'));
    bound['Unlock'] = () => Promise.reject(new Error('Call to Unlock timed out'));
    const backend = connect(bound, noEvents);
    const fail = async (p: Promise<unknown>) => {
      try {
        await p;
      } catch (error) {
        expect(error).toBeInstanceOf(BackendError);
        return errorCode(error);
      }
      return null;
    };
    expect(await fail(backend.getItem('x'))).toBe('not-found');
    expect(await fail(backend.unlock())).toBe('unknown');
    expect(codeOf('locked')).toBe('locked');
    expect(codeOf(new Error('update'))).toBe('update');
    expect(codeOf(new Error('security-key-broker'))).toBe('security-key-broker');
    expect(codeOf(new Error('security-key-unknown'))).toBe('security-key-unknown');
    expect(codeOf(new Error('changed'))).toBe('changed');
    expect(codeOf(new Error('setup-refused'))).toBe('setup-refused');
    expect(codeOf({})).toBe('unknown');
  });

  it('follows lock events and ignores other payloads', () => {
    const { bound } = fakeBound();
    let handler: (...data: unknown[]) => void = () => undefined;
    const off = vi.fn();
    const events: EventsOn = (name, cb) => {
      expect(name).toBe(LOCK_EVENT);
      handler = cb;
      return off;
    };
    const listener = vi.fn();
    const unsubscribe = connect(bound, events).onLockChange(listener);
    handler('locked');
    handler('unlocked');
    handler('weird');
    handler();
    expect(listener.mock.calls).toEqual([['locked'], ['unlocked']]);
    unsubscribe();
    expect(off).toHaveBeenCalled();
  });

  it('reports how the first sync ended', () => {
    const { bound } = fakeBound();
    const listener = vi.fn();
    const off = vi.fn();
    const unsubscribe = connect(bound, (name, cb) => {
      expect(name).toBe(SYNCED_EVENT);
      cb('');
      cb('unlock-failed');
      cb('weird');
      return off;
    }).onSynced(listener);
    expect(listener.mock.calls).toEqual([[null], ['unlock-failed'], ['unknown']]);
    unsubscribe();
    expect(off).toHaveBeenCalled();
  });

  it('reports the questions about damaged changes without their payload', () => {
    const { bound } = fakeBound();
    const listener = vi.fn();
    const off = vi.fn();
    const unsubscribe = connect(bound, (name, cb) => {
      expect(name).toBe(BROKEN_EVENT);
      cb('anything');
      return off;
    }).onBrokenChain(listener);
    expect(listener.mock.calls).toEqual([[]]);
    unsubscribe();
    expect(off).toHaveBeenCalled();
  });

  it('refuses incomplete bindings and missing globals', () => {
    const { bound } = fakeBound();
    delete bound['GetItem'];
    expect(() => connect(bound, noEvents)).toThrow('desktop bindings missing: GetItem');
    expect(() => wailsBackend({})).toThrow('not running in the Symbolon desktop app');
    expect(() => wailsBackend({ go: { vaultapp: { Bindings: fakeBound().bound } } })).toThrow();
    expect(wailsBackend({ go: { vaultapp: { Bindings: fakeBound().bound } }, runtime: { EventsOn: noEvents } })).toHaveProperty('getItem');
  });
});
