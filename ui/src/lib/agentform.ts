import type { AgentChoice, AgentInfo, AgentRule, AgentSecretDraft } from '../backend/agent-types';

/** A secret in the agent form: what the user types stays text until it is sent. */
export interface SecretForm extends Omit<AgentSecretDraft, 'hosts' | 'allow'> {
  /** Stays the same while the handle changes. */
  key: string;
  /** Title of the item or role of the broker; empty if the item is gone. */
  title: string;
  hosts: string;
  allow: string;
  ssh: boolean;
}

/** The windows offered, in seconds; a value the agent gets itself has at most an hour (spec/23 AG-2). */
const WINDOWS = [300, 900, 3600, 14_400, 43_200];
const LONGEST_PLAIN = 3600;

/** The windows of a secret; what a broker issues is valid for maxSeconds of its role at most, or an hour. */
export function windowsOf(secret: SecretForm, choice: AgentChoice | undefined): number[] {
  const most = choice?.role?.maxSeconds ?? (secret.plain || secret.brokerId !== '' ? LONGEST_PLAIN : Infinity);
  const offered = WINDOWS.filter((w) => w < most);
  return [...new Set([...offered, Math.min(most, 43_200), secret.windowSeconds])].sort((a, b) => a - b);
}

/** Names an item, or a role of a broker, among the choices. */
export function sourceOf({ itemId, brokerId, role }: { itemId: string; brokerId: string; role: string }): string {
  return brokerId === '' ? itemId : `${brokerId}/${role}`;
}

export function choiceKey(choice: AgentChoice): string {
  return sourceOf({ ...choice, role: choice.role?.name ?? '' });
}

/** The secrets of an existing agent. */
export function formOf(agent: AgentInfo): SecretForm[] {
  return agent.secrets.map((s) => ({
    key: s.handle,
    title: s.secret,
    handle: s.handle,
    itemId: s.itemId,
    field: s.field,
    totp: s.totp,
    hosts: s.destination,
    plain: s.plain,
    windowSeconds: s.windowSeconds,
    allow: s.allow.map((rule) => `${rule.methods.join(', ')} ${rule.path}`).join('\n'),
    brokerId: s.brokerId,
    role: s.brokerId === '' ? '' : s.secret,
    ssh: s.ssh,
  }));
}

/** A new secret with the safest settings that work for it. */
export function secretOf(choice: AgentChoice, taken: SecretForm[]): SecretForm {
  const { title, itemId, brokerId, role } = choice;
  const handle = freeHandle(title, taken);
  const secret = { key: handle, title, handle, itemId, field: '', totp: false, hosts: '', plain: false, windowSeconds: 3600, allow: '', brokerId, role: '', ssh: false };
  if (role !== null) {
    const hosts = role.hosts.length === 1 ? role.hosts.join() : ''; // of several, the user names those the agent needs
    return { ...secret, hosts, windowSeconds: role.maxSeconds, role: role.name, ssh: role.ssh };
  }
  const field = choice.fields.find((f) => !f.short) ?? choice.fields[0];
  return withField(secret, choice, field?.name ?? null);
}

/** The field of a secret, null for the one-time code. Short values only work when the agent gets them itself. */
export function withField(secret: SecretForm, choice: AgentChoice, field: string | null): SecretForm {
  const plain = onlyPlain(choice, field);
  return withMode({ ...secret, field: field ?? '', totp: field === null, allow: field === null ? '' : secret.allow }, plain);
}

export function onlyPlain(choice: AgentChoice | undefined, field: string | null): boolean {
  return field === null || choice?.fields.find((f) => f.name === field)?.short === true;
}

export function withMode(secret: SecretForm, plain: boolean): SecretForm {
  return { ...secret, plain, windowSeconds: plain ? Math.min(secret.windowSeconds, LONGEST_PLAIN) : secret.windowSeconds };
}

/** What the user typed as a draft. */
export function draftOf(form: SecretForm): AgentSecretDraft {
  const { handle, itemId, field, totp, plain, windowSeconds, brokerId, role } = form;
  return { handle, itemId, field, totp, hosts: words(form.hosts).map(hostOf), plain, windowSeconds, allow: rulesOf(form.allow), brokerId, role };
}

/** A pasted address as its host: "https://api.github.com/repos" is api.github.com. */
export function hostOf(text: string): string {
  return text.includes('://') && URL.canParse(text) ? new URL(text).host : text;
}

/** One rule per line: methods, then the path. */
function rulesOf(text: string): AgentRule[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
    .map((line) => {
      const path = line.split(/\s/).at(-1) as string; // may hold a comma
      return { methods: words(line.slice(0, -path.length)).map((m) => m.toUpperCase()), path };
    });
}

function words(text: string): string[] {
  return text.split(/[\s,]+/).filter((word) => word !== '');
}

/** The title as a handle (a-z 0-9 - _) that no other secret has. */
function freeHandle(title: string, taken: SecretForm[]): string {
  const base =
    title
      .toLowerCase()
      .replace(/ä/g, 'ae')
      .replace(/ö/g, 'oe')
      .replace(/ü/g, 'ue')
      .replace(/ß/g, 'ss')
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+/, '')
      .slice(0, 40)
      .replace(/-+$/, '') || 'secret';
  let handle = base;
  for (let n = 2; taken.some((s) => s.handle === handle || s.key === handle); n++) {
    handle = `${base}-${n}`;
  }
  return handle;
}
