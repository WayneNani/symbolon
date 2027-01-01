import { act, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { FakeAgents } from '../backend/fake-agents';
import { expectAccessible, renderApp } from '../test/helpers';

const dialog = async (name: string) => within(await screen.findByRole('dialog', { name }));
const MACHINE = 'Neuer Agent · 1 von 2: Rechner';
const FORM = 'Neuer Agent · 2 von 2: Was darf er?';
const FINGERPRINT = 'Fingerabdruck, den der Rechner anzeigt';
type Scope = Awaited<ReturnType<typeof dialog>>;
const box = (scope: Scope, name: string) => scope.getByRole<HTMLInputElement>('textbox', { name });
const list = (scope: Scope, name: string) => scope.getByRole<HTMLSelectElement>('combobox', { name });
const options = (select: HTMLElement) => within(select).getAllByRole('option').map((o) => o.textContent);

async function openView(prepare: (agents: FakeAgents) => void = () => undefined) {
  const app = await renderApp({}, (backend) => {
    prepare(backend.agents as FakeAgents);
  });
  await app.user.click(screen.getByRole('button', { name: 'KI-Agenten' }));
  await screen.findByText('claude-ci');
  return { ...app, agents: app.backend.agents as FakeAgents };
}

async function openForm(prepare?: (agents: FakeAgents) => void) {
  const app = await openView(prepare);
  await app.user.click(screen.getByRole('button', { name: 'Neuer Agent …' }));
  const first = await dialog(MACHINE);
  await app.user.type(await first.findByRole('textbox', { name: FINGERPRINT }), ` ${FakeAgents.FINGERPRINT.toLowerCase()}`);
  await app.user.click(first.getByRole('button', { name: 'Weiter' }));
  const form = await dialog(FORM);
  await form.findByRole('combobox', { name: 'Zugang hinzufügen' });
  return { ...app, form };
}

describe('setting up an agent (spec/23 AG-1)', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('shows the command, waits for the machine and takes only its own fingerprint', async () => {
    const { user, agents } = await openView((a) => {
      a.machines = [];
    });
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    await user.click(screen.getByRole('button', { name: 'Neuer Agent …' }));
    const d = await dialog(MACHINE);
    expect(await d.findByText(/^symbolon machine init /)).toBeTruthy();
    expect(d.getByText(/Noch kein Rechner da/)).toBeTruthy();
    expect(agents.windows).toBe(1);
    await expectAccessible();
    await user.click(d.getByRole('button', { name: 'Befehl kopieren' }));
    expect(await screen.findByText('Befehl kopiert')).toBeTruthy();
    expect(agents.copies).toBe(1);

    agents.machines = [
      { id: 'm1', name: 'build' },
      { id: 'm2', name: 'zweiter' },
    ];
    act(() => {
      vi.advanceTimersByTime(3000);
    });
    const found = await d.findByRole('combobox', { name: 'Dieser Rechner meldet sich' });
    expect(options(found)).toEqual(['build', 'zweiter']);
    await user.selectOptions(found, 'zweiter');
    const next = d.getByRole<HTMLButtonElement>('button', { name: 'Weiter' });
    expect(next.disabled).toBe(true);
    await user.type(box(d, FINGERPRINT), 'AAAA');
    await user.click(next);
    expect((await d.findByRole('alert')).textContent).toMatch(/^Das ist nicht der Fingerabdruck/);
    await expectAccessible();
    await user.clear(box(d, FINGERPRINT));
    await user.type(box(d, FINGERPRINT), FakeAgents.FINGERPRINT);
    agents.machines = [];
    await user.click(next);
    expect((await d.findByRole('alert')).textContent).toMatch(/^Dieser Rechner wartet nicht mehr/);
    agents.machines = [{ id: 'm2', name: 'zweiter' }];
    await user.click(next);
    expect(box(await dialog(FORM), 'Name').value).toBe('zweiter');
  });

  it('says when the server cannot be asked', async () => {
    const { user, agents } = await openView((a) => {
      a.failure = 'unavailable';
    });
    await user.click(screen.getByRole('button', { name: 'Neuer Agent …' }));
    const d = await dialog(MACHINE);
    const retry = await d.findByRole('button', { name: 'Erneut versuchen' });
    agents.failure = null;
    await user.click(retry);
    expect(await d.findByText(/^symbolon machine init /)).toBeTruthy();
    // The list of machines has its own answer.
    await user.click(d.getByRole('button', { name: 'Erneut versuchen' }));
    const fingerprint = await d.findByRole('textbox', { name: FINGERPRINT });
    await user.type(fingerprint, FakeAgents.FINGERPRINT);
    agents.failure = 'unavailable';
    await user.click(d.getByRole('button', { name: 'Weiter' }));
    await user.click(d.getByRole('button', { name: 'Befehl kopieren' }));
    await waitFor(() => {
      expect(screen.getAllByText(/nicht erreichbar/).length).toBeGreaterThan(0);
    });
    expect(d.queryByRole('alert')).toBeNull();
    await user.click(d.getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('writes what the user chose, with the safest settings first', async () => {
    const { user, agents, form } = await openForm();
    const submit = form.getByRole<HTMLButtonElement>('button', { name: 'Agent anlegen' });
    expect(submit.disabled).toBe(true);
    const add = list(form, 'Zugang hinzufügen');
    const foreign = within(add).getByRole<HTMLOptionElement>('option', { name: 'npm von Kim (von jemand anderem geändert)' });
    expect(foreign.disabled).toBe(true);
    await user.selectOptions(add, 'GitHub');
    await user.selectOptions(add, 'GitHub');
    await user.selectOptions(add, 'Zweiter Faktor');
    await expectAccessible();
    const [one, two] = form.getAllByRole('group', { name: 'GitHub' }).map((g) => within(g)) as [Scope, Scope];
    expect(list(one, 'Der Agent').value).toBe('proxy');
    expect(options(list(one, 'Feld'))).toEqual(['Hauptwert', 'Benutzername', 'Token', 'Einmalcode']);
    expect(options(list(one, 'Gilt je Freigabe'))).toEqual(['5 min', '15 min', '1 h', '4 h', '12 h']);
    await user.type(box(one, 'Nur für diese Adressen'), 'https://api.github.com/repos, uploads.github.com');
    await user.selectOptions(list(one, 'Feld'), 'Token');
    await user.selectOptions(list(one, 'Gilt je Freigabe'), '12 h');
    await user.type(box(one, 'Erlaubte Anfragen, eine je Zeile'), 'get, POST /repos/**{Enter}{Enter}GET /user,me');

    // A value the agent gets itself: at most an hour, with a warning.
    await user.type(box(two, 'Nur für diese Adressen'), 'github.com');
    await user.selectOptions(list(two, 'Gilt je Freigabe'), '12 h');
    await user.selectOptions(list(two, 'Der Agent'), 'bekommt den Wert selbst');
    expect(options(list(two, 'Gilt je Freigabe'))).toEqual(['5 min', '15 min', '1 h']);
    expect(two.getByText('Dann kann er ihn auch anderswo benutzen. Symbolon kann das nicht verhindern.')).toBeTruthy();
    await user.selectOptions(list(two, 'Feld'), 'Einmalcode');
    expect(list(two, 'Der Agent').disabled).toBe(true);
    expect(two.queryByRole('textbox', { name: 'Erlaubte Anfragen, eine je Zeile' })).toBeNull();
    await user.clear(box(two, 'Kurzname, unter dem der Agent danach fragt'));
    await user.type(box(two, 'Kurzname, unter dem der Agent danach fragt'), 'github-code');

    const code = within(form.getByRole('group', { name: 'Zweiter Faktor' }));
    expect(code.queryByRole('combobox', { name: 'Feld' })).toBeNull();
    expect(submit.disabled).toBe(true);
    await user.click(code.getByRole('button', { name: 'Zweiter Faktor entfernen' }));
    await user.selectOptions(list(form, 'Läuft ab'), 'nie');
    await user.click(submit);
    expect(await screen.findByText('„build“ ist eingerichtet')).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
    const shared = { itemId: 'choice-github', brokerId: '', role: '' };
    expect(agents.saved).toEqual([
      {
        agentId: '',
        revision: '',
        name: 'build',
        vaultId: 'private',
        expiresDays: 0,
        secrets: [
          {
            ...shared,
            handle: 'github',
            field: 'Token',
            totp: false,
            hosts: ['api.github.com', 'uploads.github.com'],
            plain: false,
            windowSeconds: 43_200,
            allow: [
              { methods: ['GET', 'POST'], path: '/repos/**' },
              { methods: ['GET'], path: '/user,me' },
            ],
          },
          { ...shared, handle: 'github-code', field: '', totp: true, hosts: ['github.com'], plain: true, windowSeconds: 3600, allow: [] },
        ],
      },
    ]);
  });

  it('offers what the rules of a broker allow (spec/23 AG-17, AG-20)', async () => {
    const { user, agents, form } = await openForm((a) => {
      const role = { name: 'admin', ssh: true, hosts: ['web-01.example.org', 'web-02.example.org'], maxSeconds: 1800 };
      a.items.push({ itemId: '', title: 'admin', fields: [], totp: false, foreign: false, brokerId: 'b1', broker: 'Broker (R7QW-3HXM)', role });
    });
    const add = list(form, 'Zugang hinzufügen');
    expect(within(add).getByRole('group', { name: 'Aus dem Tresor Privat' })).toBeTruthy();
    expect(options(within(add).getByRole('group', { name: 'Über den Broker' }))).toEqual([
      'diag-web · web-01.example.org',
      'gh-issues',
      'admin · web-01.example.org · web-02.example.org',
    ]);
    for (const option of ['diag-web · web-01.example.org', 'gh-issues', 'admin · web-01.example.org · web-02.example.org']) {
      await user.selectOptions(add, option);
    }
    await expectAccessible();
    const [one, token, two] = ['diag-web', 'gh-issues', 'admin'].map((name) => within(form.getByRole('group', { name }))) as [Scope, Scope, Scope];
    expect(one.getByText('SSH-Zugang über den Broker. Den Schlüssel sieht der Agent nicht.')).toBeTruthy();
    expect(one.queryByRole('combobox', { name: 'Der Agent' })).toBeNull();
    expect(one.queryByRole('textbox', { name: 'Erlaubte Anfragen, eine je Zeile' })).toBeNull();
    expect(box(one, 'Nur für diese Server').value).toBe('web-01.example.org');
    expect(options(list(one, 'Gilt je Freigabe'))).toEqual(['5 min', '15 min', '1 h']);
    await user.selectOptions(list(one, 'Gilt je Freigabe'), '5 min');

    // Of several servers the user names those the agent needs.
    expect(box(two, 'Nur für diese Server').value).toBe('');
    expect(two.getByText('Der Broker erlaubt: web-01.example.org, web-02.example.org')).toBeTruthy();
    expect(options(list(two, 'Gilt je Freigabe'))).toEqual(['5 min', '15 min', '30 min']);
    await user.type(box(two, 'Nur für diese Server'), 'web-02.example.org');

    expect(token.getByText('Kurzlebiges Token vom Broker. Der Agent sieht es nicht.')).toBeTruthy();
    expect(options(list(token, 'Gilt je Freigabe'))).toEqual(['5 min', '15 min']);
    await user.type(box(token, 'Nur für diese Adressen'), 'api.github.com');
    await user.type(box(token, 'Erlaubte Anfragen, eine je Zeile'), 'GET /repos/**');
    await user.click(form.getByRole('button', { name: 'Agent anlegen' }));
    await screen.findByText('„build“ ist eingerichtet');
    const shared = { itemId: '', field: '', totp: false, plain: false, brokerId: 'b1' };
    expect(agents.saved[0]?.secrets).toEqual([
      { ...shared, handle: 'diag-web', role: 'diag-web', hosts: ['web-01.example.org'], windowSeconds: 300, allow: [] },
      { ...shared, handle: 'gh-issues', role: 'gh-issues', hosts: ['api.github.com'], windowSeconds: 900, allow: [{ methods: ['GET'], path: '/repos/**' }] },
      { ...shared, handle: 'admin', role: 'admin', hosts: ['web-02.example.org'], windowSeconds: 1800, allow: [] },
    ]);
  });

  it('tells two brokers with the same role apart', async () => {
    const { user, agents, form } = await openForm((a) => {
      const role = a.items.find((i) => i.title === 'diag-web');
      a.items.push({ ...role!, brokerId: 'b2', broker: 'Broker (K4TN-8PXC)' });
    });
    const add = list(form, 'Zugang hinzufügen');
    expect(within(add).getByRole('group', { name: 'Über den Broker Broker (R7QW-3HXM)' })).toBeTruthy();
    const second = within(within(add).getByRole('group', { name: 'Über den Broker Broker (K4TN-8PXC)' }));
    await user.selectOptions(add, second.getByRole('option', { name: 'diag-web · web-01.example.org' }));
    await user.click(form.getByRole('button', { name: 'Agent anlegen' }));
    await screen.findByText('„build“ ist eingerichtet');
    expect(agents.saved[0]?.secrets[0]?.brokerId).toBe('b2');
  });

  it('starts over in another vault and explains what does not fit', async () => {
    const { user, agents, form } = await openForm();
    await user.selectOptions(list(form, 'Zugang hinzufügen'), 'Datenbank');
    const db = within(form.getByRole('group', { name: 'Datenbank' }));
    expect(db.getByText(/^Kurze Werte und Einmalcodes/)).toBeTruthy();
    await user.selectOptions(list(form, 'Tresor'), 'homelab');
    await waitFor(() => {
      expect(form.queryByRole('group', { name: 'Datenbank' })).toBeNull();
    });
    await user.selectOptions(list(form, 'Zugang hinzufügen'), 'Forgejo token');
    await user.type(box(form, 'Nur für diese Adressen'), 'kein host');
    const submit = form.getByRole('button', { name: 'Agent anlegen' });
    agents.failure = 'invalid';
    await user.click(submit);
    expect((await form.findByRole('alert')).textContent).toMatch(/^Das passt noch nicht/);
    agents.failure = 'unavailable';
    await user.click(submit);
    expect(await screen.findByText(/nicht erreichbar/)).toBeTruthy();
    expect(agents.saved).toEqual([]);
  });

  it('says when a vault has nothing for an agent or cannot be read', async () => {
    const { user, agents, form } = await openForm((a) => {
      a.items = a.items.filter((i) => i.itemId === 'choice-db');
    });
    agents.items = [];
    await user.selectOptions(list(form, 'Tresor'), 'homelab');
    expect(await form.findByText('In diesem Tresor ist nichts, was ein Agent benutzen kann.')).toBeTruthy();
    agents.failure = 'unavailable';
    await user.selectOptions(list(form, 'Tresor'), 'Privat');
    const retry = await form.findByRole('button', { name: 'Erneut versuchen' });
    agents.failure = null;
    await user.click(retry);
    expect(await form.findByText(/ist nichts, was ein Agent/)).toBeTruthy();
  });
});

describe('changing an agent (spec/23 AG-2)', () => {
  it('keeps what the user does not touch', async () => {
    const { user, agents } = await openView();
    const [ci] = await agents.list();
    ci?.secrets.push(
      { handle: 'deploy', secret: 'rolle', destination: 'git.example.org', plain: true, windowSeconds: 600, itemId: '', field: '', totp: false, brokerId: 'b1', ssh: true, allow: [] },
      { handle: 'weg', secret: '', destination: 'x.example.org', plain: true, windowSeconds: 600, itemId: 'gone', field: '', totp: false, brokerId: '', ssh: false, allow: [] },
    );
    await user.click(screen.getByRole('button', { name: 'claude-ci bearbeiten …' }));
    const form = await dialog('„claude-ci“ bearbeiten');
    await form.findByText('Eintrag fehlt');
    expect(form.queryByRole('combobox', { name: 'Tresor' })).toBeNull();
    const role = within(form.getByRole('group', { name: 'rolle' }));
    expect(role.getByText('SSH-Zugang über den Broker.')).toBeTruthy(); // the agent sees the key of a plain one
    expect(role.getByText(/^Die Regeln des Brokers enthalten diesen Zugang nicht mehr/)).toBeTruthy();
    expect(role.getByText(/^Dann kann er ihn auch anderswo benutzen/)).toBeTruthy();
    expect(options(list(role, 'Gilt je Freigabe'))).toEqual(['5 min', '10 min', '15 min', '1 h']);
    const gone = within(form.getByRole('group', { name: 'weg' }));
    expect(options(list(gone, 'Gilt je Freigabe'))).toEqual(['5 min', '10 min', '15 min', '1 h']);
    await expectAccessible();
    await user.click(gone.getByRole('button', { name: 'weg entfernen' }));
    await user.clear(box(form, 'Name'));
    await user.type(box(form, 'Name'), 'ci');
    const submit = form.getByRole('button', { name: 'Speichern' });
    agents.failure = 'changed';
    await user.click(submit);
    expect((await form.findByRole('alert')).textContent).toMatch(/^Der Eintrag wurde inzwischen geändert/);
    agents.failure = null;
    await user.click(submit);
    expect(await screen.findByText('„ci“ ist geändert')).toBeTruthy();
    const [draft] = agents.saved;
    expect(draft).toMatchObject({ agentId: 'agent-ci', revision: 'r1', name: 'ci', vaultId: 'private', expiresDays: -1 });
    expect(draft?.secrets.map((s) => [s.handle, s.hosts, s.brokerId, s.role])).toEqual([
      ['db', ['db.example.org'], '', ''],
      ['forgejo', ['api.forgejo.example.org'], '', ''],
      ['deploy', ['git.example.org'], 'b1', 'rolle'],
    ]);
    expect(draft?.secrets[1]).toMatchObject({ windowSeconds: 43_200, allow: [{ methods: ['GET', 'HEAD'], path: '/api/v1/repos/**' }] });
  });
});
