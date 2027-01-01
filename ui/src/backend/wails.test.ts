import { describe, expect, it, vi } from 'vitest';
import methods from './desktop-methods.json';
import type { AccountBackend } from './account-types';
import type { AgentBackend } from './agent-types';
import type { BrowserBackend } from './browser-types';
import type { AutoTypeBackend } from './autotype-types';
import type { IconBackend } from './icon-types';
import type { LinksBackend } from './links-types';
import type { SecurityKeyBackend } from './securitykey-types';
import type { SettingsBackend } from './settings-types';
import type { AdminBackend } from './types';
import type { SharingBackend } from './sharing-types';
import type { ExportBackend } from './export-types';
import type { SshAgentBackend } from './ssh-types';
import type { TransparencyBackend } from './transparency-types';
import type { ImportBackend } from './import-types';
import type { ContactsBackend } from './contacts-types';
import type { ConsentBackend } from './consent-types';
import type { EmergencyBackend } from './emergency-types';
import type { ForksBackend } from './forks-types';
import type { IdPBackend } from './idp-types';
import { BackendError, errorCode, type TPMBackend, type VaultBackend } from './types';
import { BROKEN_EVENT, codeOf, DESKTOP_METHODS, LOCK_EVENT, SYNCED_EVENT, wailsBackend, WailsBackend, type Bound, type EventsOn } from './wails';
import { BROWSER_EVENT } from './wails-browser';
import { TOUCH_EVENT } from './wails-securitykey';
import { SSH_EVENT } from './wails-ssh';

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

/** The VaultBackend methods and the arguments each one passes through. */
const cases: [keyof VaultBackend, string, unknown[]][] = [
  ['getAppInfo', 'GetAppInfo', []],
  ['getSetup', 'GetSetup', []],
  ['pairingQR', 'PairingQR', ['0000-0000']],
  ['startPairing', 'StartPairing', [{ server: 'https://s', handle: 'h', deviceName: 'd', rpId: '' }]],
  ['awaitPairing', 'AwaitPairing', []],
  ['cancelPairing', 'CancelPairing', []],
  ['getSyncStatus', 'GetSyncStatus', []],
  ['syncNow', 'SyncNow', []],
  ['getLockState', 'GetLockState', []],
  ['unlock', 'Unlock', []],
  ['lock', 'Lock', []],
  ['getOverview', 'GetOverview', []],
  ['listItems', 'ListItems', [{ scope: { kind: 'all' }, text: '', filter: 'all' }]],
  ['getItem', 'GetItem', ['i']],
  ['revealField', 'RevealField', ['i', 'f']],
  ['copyField', 'CopyField', ['i', 'f']],
  ['getTotpCode', 'GetTotpCode', ['i']],
  ['copyTotpCode', 'CopyTotpCode', ['i']],
  ['openUrl', 'OpenUrl', ['i', 2]],
  ['setFavorite', 'SetFavorite', ['i', true]],
  ['generatePassword', 'GeneratePassword', []],
  ['createItem', 'CreateItem', ['v', { type: 'note' }]],
  ['updateItem', 'UpdateItem', ['i', { type: 'note' }]],
  ['saveToPersonal', 'SaveToPersonal', ['i', { type: 'note' }]],
  ['addAttachment', 'AddAttachment', ['i']],
  ['saveAttachment', 'SaveAttachment', ['i', 'a']],
  ['removeAttachment', 'RemoveAttachment', ['i', 'a']],
  ['listTrash', 'ListTrash', []],
  ['moveToTrash', 'MoveToTrash', ['i']],
  ['restoreItem', 'RestoreItem', ['i']],
  ['purgeItem', 'PurgeItem', ['i']],
  ['getHistory', 'GetHistory', ['i']],
  ['getDiff', 'GetDiff', ['i', 0, 1]],
  ['revealDiffValue', 'RevealDiffValue', ['i', 0, 1, 'e']],
  ['restoreVersion', 'RestoreVersion', ['i', 1]],
  ['getVersionAttachments', 'GetVersionAttachments', ['i', 1]],
  ['saveVersionAttachment', 'SaveVersionAttachment', ['i', 1, 'a']],
  ['getSecurityReport', 'GetSecurityReport', []],
  ['getSignInPlaces', 'GetSignInPlaces', []],
  ['getAlerts', 'GetAlerts', []],
  ['resolveAlert', 'ResolveAlert', ['a', 'acknowledge']],
  ['getBrokenChain', 'GetBrokenChain', []],
  ['answerBrokenChain', 'AnswerBrokenChain', ['1', true]],
];

/** The SshAgentBackend methods (AP 2.12) and the arguments each one passes through. */
const sshCases: [keyof SshAgentBackend, string, unknown[]][] = [
  ['getAgent', 'GetSshAgent', []],
  ['setAgentEnabled', 'SetSshAgentEnabled', [false]],
  ['getKey', 'GetSshKey', ['i']],
  ['setKey', 'SetSshKey', ['i', { load: 'always', lifetimeMinutes: 60, onDemand: true }]],
  ['copyPublicKey', 'CopySshPublicKey', ['i']],
  ['generateKey', 'GenerateSshKey', ['v', 'GitHub', 'laptop', 'ed25519']],
  ['saveKey', 'SaveSshKey', ['i', '1234']],
  ['setUpGitSigning', 'SetUpSshGitSigning', ['i', 'SHA256:x']],
  ['getLog', 'GetSshLog', []],
  ['getConfirmation', 'GetSshConfirmation', []],
  ['answerConfirmation', 'AnswerSshConfirmation', ['1', 'deny']],
];

/** The BrowserBackend methods (AP 2.4) and the arguments each one passes through. */
const browserCases: [keyof BrowserBackend, string, unknown[]][] = [
  ['getPairing', 'GetBrowserPairing', []],
  ['answerPairing', 'AnswerBrowserPairing', ['1', '12345678']],
  ['denyPairing', 'DenyBrowserPairing', ['1']],
  ['listExtensions', 'ListBrowserExtensions', []],
  ['getSetup', 'BrowserSetup', []],
  ['copySetup', 'CopyBrowserSetup', []],
  ['removeExtension', 'RemoveBrowserExtension', ['ab']],
  ['listReleases', 'ListBrowserReleases', ['ab']],
];

/** The IconBackend methods (AP 3.11, spec/19) and the arguments each one passes through. */
const iconCases: [keyof IconBackend, string, unknown[]][] = [
  ['getSettings', 'GetIconSettings', []],
  ['setSettings', 'SetIconSettings', [{ enabled: true, service: 'https://icons.example.org' }]],
  ['getItemIcons', 'GetItemIcons', [['a', 'b']]],
  ['refresh', 'RefreshIcons', []],
];

/** The AdminBackend methods (OI-111) and the arguments each one passes through. */
const adminCases: [keyof AdminBackend, string, unknown[]][] = [
  ['listOrgs', 'ListOrgs', []],
  ['getOrgAdmin', 'GetOrgAdmin', ['o']],
  ['approveProposal', 'ApproveProposal', ['o', 'p']],
  ['withdrawProposal', 'WithdrawProposal', ['o', 'p', true]],
  ['releaseOrg', 'ReleaseOrg', ['o']],
  ['createOrg', 'CreateOrg', ['Familie']],
  ['joinOrg', 'JoinOrg', ['symbolon-org:a', 'Familie']],
  ['invite', 'InviteMember', ['o']],
  ['copyInvitation', 'CopyInvitation', ['symbolon-org:a']],
  ['meetApplicant', 'MeetApplicant', ['o', 'a']],
  ['admit', 'AdmitMember', ['o', 'a', 'Familie', '1 2']],
  ['setRole', 'SetMemberRole', ['o', 'a', 'admin']],
  ['removeMember', 'RemoveMember', ['o', 'a']],
  ['previewOffboard', 'PreviewOffboard', ['o', 'a']],
  ['offboard', 'OffboardMember', ['o', 'a']],
  ['setGroup', 'SetOrgGroup', ['o', '', 'Familie', ['a'], []]],
  ['previewPolicy', 'PreviewOrgPolicy', ['o', { export: 'false' }]],
  ['proposePolicy', 'ProposeOrgPolicy', ['o']],
  ['setThreshold', 'SetOrgThreshold', ['o', 2]],
  ['grantVaultAdmins', 'GrantVaultAdmins', ['o']],
  ['compareDirectory', 'CompareDirectory', ['o', { names: 'mia', url: '', group: '', token: '' }]],
  ['resetIdP', 'ResetIdPAccount', ['o', 'a']],
];

/** The LinksBackend methods (OI-170) and the arguments each one passes through. */
const linksCases: [keyof LinksBackend, string, unknown[]][] = [
  ['listRequestLinks', 'ListRequestLinks', []],
  ['createRequestLink', 'CreateRequestLink', [{ purpose: 'p' }]],
  ['revokeRequestLink', 'RevokeRequestLink', ['r']],
  ['getRequestInbox', 'GetRequestInbox', []],
  ['revealSubmissionValue', 'RevealSubmissionValue', ['r', 1, 0]],
  ['acceptSubmission', 'AcceptSubmission', ['r', 1, null]],
  ['discardSubmission', 'DiscardSubmission', ['r', 1]],
  ['listShareLinks', 'ListShareLinks', []],
  ['createShareLink', 'CreateShareLink', ['i', { urls: true }]],
  ['revokeShareLink', 'RevokeShareLink', ['s']],
];

/** The SettingsBackend methods (OI-75). */
const settingsCases: [keyof SettingsBackend, string, unknown[]][] = [
  ['getSettings', 'GetSettings', []],
  ['setSettings', 'SetSettings', [{ idleLockMinutes: 5 }]],
  ['getRemovalPlan', 'GetRemovalPlan', ['d']],
  ['renameDevice', 'RenameDevice', ['d', 'n']],
  ['removeDevice', 'RemoveDevice', ['d']],
  ['expectPairing', 'ExpectPairing', []],
  ['receivePairing', 'ReceivePairing', ['c']],
  ['approvePairing', 'ApprovePairing', ['a']],
  ['declinePairing', 'DeclinePairing', []],
];

/** The SecurityKeyBackend methods (spec/07 KS-9). */
const securityKeyCases: [keyof SecurityKeyBackend, string, unknown[]][] = [
  ['getSecurityKey', 'GetSecurityKey', []],
  ['unlockWithSecurityKey', 'UnlockWithSecurityKey', ['1234']],
  ['enrollSecurityKey', 'EnrollSecurityKey', ['']],
  ['removeSecurityKey', 'RemoveSecurityKey', ['id']],
  ['renameSecurityKey', 'RenameSecurityKey', ['id', 'n']],
  ['removeKeyStoreCopy', 'RemoveKeyStoreCopy', ['1234']],
  ['registerKeyAuthority', 'RegisterKeyAuthority', ['1234', 'YubiKey 5 Series', ['a'], true]],
  ['declineKeyAuthority', 'DeclineKeyAuthority', ['id']],
  ['readKeyPasskeys', 'ReadKeyPasskeys', ['1234', 'YubiKey A']],
  ['setKeyPasskey', 'SetKeyPasskey', ['item', 'YubiKey A', true]],
];

/** The AgentBackend methods (spec/23 §5). */
const agentCases: [keyof AgentBackend, string, unknown[]][] = [
  ['list', 'GetAgents', []],
  ['openWindow', 'OpenAgentWindow', [true]],
  ['copyCommand', 'CopyAgentCommand', [true]],
  ['waiting', 'GetWaitingMachines', []],
  ['compare', 'CompareAgentMachine', ['m', 'ABCD']],
  ['choices', 'GetAgentChoices', ['v']],
  ['save', 'SaveAgent', [{ agentId: '', name: 'build', vaultId: 'v', expiresDays: 30, secrets: [] }]],
  ['revoke', 'RevokeAgent', ['i1']],
  ['brokers', 'GetBrokers', []],
  ['brokerVaults', 'GetBrokerVaults', []],
  ['saveBroker', 'SaveBroker', ['v']],
  ['removeBroker', 'RemoveBroker', ['m']],
  ['getRequests', 'GetAgentRequests', []],
  ['answer', 'AnswerAgentRequest', ['r', 'h', 'approve']],
];

/** The AutoTypeBackend methods (spec/25). */
const autoTypeCases: [keyof AutoTypeBackend, string, unknown[]][] = [
  ['getStatus', 'GetAutoType', []],
  ['setEnabled', 'SetAutoTypeEnabled', [true]],
  ['getItem', 'GetItemAutoType', ['i']],
  ['setItem', 'SetItemAutoType', ['i', '{PASSWORD}']],
  ['run', 'AutoType', ['i']],
  ['cancel', 'CancelAutoType', []],
];

/** The AccountBackend methods (OI-75). */
const accountCases: [keyof AccountBackend, string, unknown[]][] = [
  ['newRecoveryCodes', 'NewRecoveryCodes', []],
  ['confirmRecoveryCodes', 'ConfirmRecoveryCodes', ['c']],
  ['discardRecoveryCodes', 'DiscardRecoveryCodes', []],
  ['startNewState', 'StartNewState', []],
  ['startAccount', 'StartAccount', [{ server: 's' }]],
  ['confirmAccount', 'ConfirmAccount', ['c']],
  ['beginKeySetup', 'BeginKeySetup', [{ server: 's' }, true]],
  ['enrollSetupKey', 'EnrollSetupKey', ['1234']],
  ['nameSetupKey', 'NameSetupKey', ['k', 'n']],
  ['removeSetupKey', 'RemoveSetupKey', ['k']],
  ['finishKeySetup', 'FinishKeySetup', []],
  ['beginKeyPairing', 'BeginKeyPairing', [{ server: 's', rpId: 'r' }, false]],
  ['startKeyPairing', 'StartKeyPairing', []],
  ['startRecovery', 'StartRecovery', [{ server: 's' }]],
  ['recoverWithKeys', 'RecoverWithKeys', [true]],
  ['finishRecovery', 'FinishRecovery', ['c', null]],
  ['beginKeySignIn', 'BeginKeySignIn', [{ server: 's', rpId: 'r' }, true]],
  ['finishKeySignIn', 'FinishKeySignIn', ['1234']],
  ['cancelSetup', 'CancelSetup', []],
  ['startConfirmation', 'StartConfirmation', []],
  ['awaitConfirmation', 'AwaitConfirmation', []],
  ['cancelConfirmation', 'CancelConfirmation', []],
  ['getAccountHistory', 'GetAccountHistory', []],
  ['confirmByHistory', 'ConfirmByHistory', ['h', 'exact']],
  ['getConfirmationRequest', 'GetConfirmationRequest', ['c']],
  ['approveConfirmation', 'ApproveConfirmation', ['c', 'd']],
  ['getAccount', 'GetAccount', []],
  ['deleteAccount', 'DeleteAccount', ['alice']],
];

/** The TransparencyBackend methods (spec/20 §5, OI-203). */
const transparencyCases: [keyof TransparencyBackend, string, unknown[]][] = [
  ['getTransparency', 'GetTransparency', []],
  ['setWitnesses', 'SetWitnesses', [['ab'], 1]],
  ['confirmGeneration', 'ConfirmGeneration', [2]],
  ['saveEvidence', 'SaveTransparencyEvidence', []],
];

/** The ForksBackend methods (spec/03 FR-4…FR-8). */
const forkCases: [keyof ForksBackend, string, unknown[]][] = [
  ['getAccountFork', 'GetAccountFork', []],
  ['acceptAccountFork', 'AcceptAccountFork', []],
  ['resolveAccountFork', 'ResolveAccountFork', ['code', ['a']]],
  ['reupload', 'Reupload', []],
  ['getLogFork', 'GetLogFork', ['fork:vault:v']],
  ['acceptLogFork', 'AcceptLogFork', ['fork:vault:v']],
  ['resolveLogFork', 'ResolveLogFork', ['fork:vault:v']],
];

/** The ImportBackend methods (spec/11 IE-24, OI-103). */
const importCases: [keyof ImportBackend, string, unknown[]][] = [
  ['chooseImportFile', 'ChooseImportFile', []],
  ['importPreview', 'ImportPreview', [{ format: 'auto', vaultId: 'v', password: null, allowDuplicates: false, confirmKdf: false }]],
  ['importCommit', 'ImportCommit', []],
  ['cancelImport', 'CancelImport', []],
];

/** The ContactsBackend methods (spec/13 AV-7a, OI-8). */
const consentCases: [keyof ConsentBackend, string, unknown[]][] = [
  ['getWaitingVaults', 'GetWaitingVaults', ['v']],
  ['acceptVaultOwner', 'AcceptVaultOwner', ['v', 'bob']],
];

const contactCases: [keyof ContactsBackend, string, unknown[]][] = [
  ['listContacts', 'ListContacts', []],
  ['addContact', 'AddContact', ['bob']],
  ['verifyContact', 'VerifyContact', ['a', '1 2']],
  ['checkContact', 'CheckContact', ['a']],
  ['acceptKeyChange', 'AcceptKeyChange', ['a', '1 2']],
  ['acceptContactResolution', 'AcceptContactResolution', ['a', 'h']],
];

/** The SharingBackend methods (spec/05 §8). */
const sharingCases: [keyof SharingBackend, string, unknown[]][] = [
  ['createVault', 'CreateVault', ['Haus', 'shared', '']],
  ['getAccess', 'GetVaultAccess', ['v']],
  ['share', 'ShareVault', ['v', 'a', 'read', '']],
  ['shareWithGroup', 'ShareVaultWithGroup', ['v', 'o', 'g', ['a'], 'write']],
  ['previewRemoval', 'PreviewUnshare', ['v', ['a']]],
  ['remove', 'UnshareVault', ['v', ['a']]],
  ['getReads', 'GetVaultReads', ['v']],
  ['setUpEmergencyAccess', 'SetUpBreakGlass', ['v', 'a', 'read', 3600, 14_400]],
  ['endEmergencyAccess', 'EndBreakGlass', ['v', 'a']],
  ['requestAccess', 'RequestAccess', ['v', 'read', '', 'Umzug', false]],
  ['getOwnRequests', 'GetOwnAccessRequests', []],
  ['grantRequest', 'GrantRequest', ['v', 'r', 'h', 'read', '']],
  ['denyRequest', 'DenyRequest', ['v', 'r']],
  ['getVaultRelease', 'GetVaultRelease', ['waits:v']],
  ['releaseVault', 'ReleaseVault', ['waits:v']],
];

/** The TPMBackend methods (spec/07 KS-25). */
const tpmCases: [keyof TPMBackend, string, unknown[]][] = [
  ['getTPM', 'GetTPM', []],
  ['unlockWithPIN', 'UnlockWithPIN', ['1234']],
];

/** The IdPBackend methods (spec/24 IP-8a, OI-250). */
const idpCases: [keyof IdPBackend, string, unknown[]][] = [
  ['listIdPOrgs', 'ListIdPOrgs', []],
  ['idpLogin', 'IdPLogin', ['org']],
  ['cancelIdPLogin', 'CancelIdPLogin', []],
];

/** The EmergencyBackend methods (spec/12). */
const exportCases: [keyof ExportBackend, string, unknown[]][] = [['exportData', 'ExportData', ['csv', ['v'], '1234']]];

/** The EmergencyBackend methods (spec/12). */
const emergencyCases: [keyof EmergencyBackend, string, unknown[]][] = [
  ['getEmergency', 'GetEmergency', []],
  ['setupEmergency', 'SetupEmergency', [['a', 'b'], 2, 14]],
  ['finishEmergency', 'FinishEmergency', []],
  ['revokeEmergency', 'RevokeEmergency', []],
  ['requestEmergency', 'RequestEmergency', ['a']],
  ['approveEmergency', 'ApproveEmergency', ['r', 'h']],
  ['openEmergency', 'OpenEmergency', ['r', 'robin', null]],
  ['switchAccount', 'SwitchAccount', ['a']],
  ['removeAccount', 'RemoveAccount', ['a']],
];

/** Every Go method the sub-backends call. */
const surface = [exportCases, cases, sshCases, browserCases, iconCases, adminCases, linksCases, settingsCases, securityKeyCases, tpmCases, agentCases, autoTypeCases, accountCases, transparencyCases, importCases, contactCases, sharingCases, consentCases, idpCases, emergencyCases, forkCases].flatMap((list) =>
  list.map((c) => c[1]),
);

describe('WailsBackend', () => {
  it('covers exactly the Go binding surface', () => {
    expect([...surface].sort()).toEqual([...DESKTOP_METHODS].sort());
  });

  it.each(accountCases)('account.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const account = new WailsBackend(bound, noEvents).account as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(account[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(transparencyCases)('transparency.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const tr = new WailsBackend(bound, noEvents).transparency as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(tr[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(exportCases)('exporter.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const exporter = new WailsBackend(bound, noEvents).exporter as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(exporter[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(forkCases)('forks.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const forks = new WailsBackend(bound, noEvents).forks as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(forks[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(emergencyCases)('emergency.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const emergency = new WailsBackend(bound, noEvents).emergency as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(emergency[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(idpCases)('idp.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const idp = new WailsBackend(bound, noEvents).idp as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(idp[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(consentCases)('consent.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const consent = new WailsBackend(bound, noEvents).consent as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(consent[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(contactCases)('contacts.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const contacts = new WailsBackend(bound, noEvents).contacts as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(contacts[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(sharingCases)('sharing.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const sharing = new WailsBackend(bound, noEvents).sharing as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(sharing[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(importCases)('importer.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const imp = new WailsBackend(bound, noEvents).importer as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(imp[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(agentCases)('agents.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const agents = new WailsBackend(bound, noEvents).agents as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(agents[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(autoTypeCases)('autoType.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const autoType = new WailsBackend(bound, noEvents).autoType as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(autoType[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(tpmCases)('tpm.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const tpm = new WailsBackend(bound, noEvents).tpm as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(tpm[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(securityKeyCases)('securityKey.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const key = new WailsBackend(bound, noEvents).securityKey as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(key[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(settingsCases)('settings.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const settings = new WailsBackend(bound, noEvents).settings as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(settings[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(linksCases)('links.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const links = new WailsBackend(bound, noEvents).links as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(links[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(iconCases)('icons.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const icons = new WailsBackend(bound, noEvents).icons as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(icons[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(adminCases)('admin.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const admin = new WailsBackend(bound, noEvents).admin as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(admin[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it.each(browserCases)('browser.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const browser = new WailsBackend(bound, noEvents).browser as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(browser[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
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
    const unsubscribe = new WailsBackend(bound, events).browser.onPairing(listener);
    handler('x');
    expect(listener).toHaveBeenCalledTimes(1);
    unsubscribe();
    expect(off).toHaveBeenCalled();
  });

  it.each(sshCases)('ssh.%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const ssh = new WailsBackend(bound, noEvents).ssh as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(ssh[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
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
    const unsubscribe = new WailsBackend(bound, events).securityKey.onTouch(listener);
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
    const unsubscribe = new WailsBackend(bound, events).ssh.onRequest(listener);
    handler();
    handler('anything');
    expect(listener).toHaveBeenCalledTimes(2);
    unsubscribe();
    expect(off).toHaveBeenCalled();
  });

  it.each(cases)('%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const backend = new WailsBackend(bound, noEvents) as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(backend[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it('maps Go error codes and nothing else', async () => {
    const { bound } = fakeBound();
    bound['GetItem'] = () => Promise.reject(new Error('not-found'));
    bound['Unlock'] = () => Promise.reject(new Error('Call to Unlock timed out'));
    const backend = new WailsBackend(bound, noEvents);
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
    const unsubscribe = new WailsBackend(bound, events).onLockChange(listener);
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
    const unsubscribe = new WailsBackend(bound, (name, cb) => {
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
    const unsubscribe = new WailsBackend(bound, (name, cb) => {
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
    expect(() => new WailsBackend(bound, noEvents)).toThrow('desktop bindings missing: GetItem');
    expect(() => wailsBackend({})).toThrow('not running in the Symbolon desktop app');
    expect(() => wailsBackend({ go: { vaultapp: { Bindings: fakeBound().bound } } })).toThrow();
    expect(wailsBackend({ go: { vaultapp: { Bindings: fakeBound().bound } }, runtime: { EventsOn: noEvents } })).toBeInstanceOf(
      WailsBackend,
    );
  });
});
