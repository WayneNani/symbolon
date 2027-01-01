import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { FakeLinks } from '../backend/fake-links';
import { FakeBackend } from '../backend/fake';
import { BackendError } from '../backend/types';
import { expectAccessible, findInDom, renderApp, renderWithBackend } from '../test/helpers';
import { LinksSection, LinksView, parseFields } from './LinksView';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'Anfragen und Links' }));
const SECRET = 'Kiefer-Regal-Fluss-42'; // gitleaks:allow (example data)

async function openView(prepare: (links: FakeLinks) => void = () => undefined, options: { links?: boolean } = {}) {
  const app = await renderApp(options, (backend) => {
    if (backend.links !== undefined) {
      prepare(backend.links);
    }
  });
  await app.user.click(nav().getByRole('button', { name: 'Anfragen und Links' }));
  await screen.findByRole('heading', { name: 'Anfragen und Links', level: 2 });
  return { ...app, links: app.backend.links as FakeLinks };
}

describe('LinksView', () => {
  it('says calmly what the server does not offer', async () => {
    const no = () => Promise.reject(new BackendError('not-offered'));
    await openView((links) => {
      links.getRequestInbox = no;
      links.listRequestLinks = no;
    });
    expect(await view().findAllByText('Dein Server bietet das nicht an. Wer ihn betreibt, kann es einschalten.')).toHaveLength(2);
    expect(view().queryByRole('alert')).toBeNull();
    expect(view().queryByRole('button', { name: /^(Neue Anfrage|Erneut versuchen)/ })).toBeNull();
    expect(await view().findByRole('heading', { name: 'Freigabe-Links' })).toBeTruthy(); // offered on its own
    await expectAccessible();
  });

  it('shows the inbox unconfirmed with concealed values masked, reveals one on request', async () => {
    const { user } = await openView();
    const sub = await view().findByRole('listitem', { name: 'Einsendung Nr. 1' });
    expect(within(sub).getByText('admin\\u202e')).toBeTruthy();
    expect(within(sub).getByText('verborgen')).toBeTruthy();
    expect(findInDom(SECRET)).toEqual({ text: false, attribute: false, formValue: false });
    expect(view().getByText(/Nicht bestätigt/)).toBeTruthy();
    expect(view().getByText(/Doppelt: gleich wie Nr. 1/)).toBeTruthy();
    expect(view().getByText(/Beschädigt/)).toBeTruthy();
    expect(view().getByText('„Zugang zum Kundenserver web-01“ → Persönlich')).toBeTruthy();
    await expectAccessible();
    await user.click(within(sub).getByRole('button', { name: 'Passwort zeigen' }));
    expect(await within(sub).findByText(SECRET)).toBeTruthy();
    expect(findInDom(SECRET).attribute).toBe(false);
    await user.click(within(sub).getByRole('button', { name: 'Passwort verbergen' }));
    expect(findInDom(SECRET).text).toBe(false);
  });

  it('accepts a submission with a title and discards one after asking', async () => {
    const { user, links } = await openView();
    const sub = await view().findByRole('listitem', { name: 'Einsendung Nr. 1' });
    expect(within(view().getByRole('listitem', { name: 'Einsendung Nr. 3' })).queryByRole('button', { name: 'Übernehmen' })).toBeNull();
    await user.click(within(sub).getByRole('button', { name: 'Übernehmen' }));
    let dialog = await screen.findByRole('dialog', { name: 'Als neuen Eintrag übernehmen?' });
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await user.click(within(sub).getByRole('button', { name: 'Übernehmen' }));
    dialog = await screen.findByRole('dialog');
    const title = within(dialog).getByRole('textbox', { name: 'Titel des neuen Eintrags' });
    await user.clear(title);
    await user.type(title, 'web-01');
    await user.click(within(dialog).getByRole('button', { name: 'Übernehmen' }));
    expect(await screen.findByText('Übernommen')).toBeTruthy();
    expect(links.accepted).toEqual([['r1', 1, 'web-01']]);
    await waitFor(() => {
      expect(view().queryByRole('listitem', { name: 'Einsendung Nr. 1' })).toBeNull();
    });
    // An empty title takes the purpose.
    await user.click(within(view().getByRole('listitem', { name: 'Einsendung Nr. 2' })).getByRole('button', { name: 'Übernehmen' }));
    dialog = await screen.findByRole('dialog');
    await user.clear(within(dialog).getByRole('textbox'));
    await user.click(within(dialog).getByRole('button', { name: 'Übernehmen' }));
    await waitFor(() => {
      expect(links.accepted[1]).toEqual(['r1', 2, null]);
    });
    const damaged = await view().findByRole('listitem', { name: 'Einsendung Nr. 3' });
    await user.click(within(damaged).getByRole('button', { name: 'Verwerfen' }));
    dialog = await screen.findByRole('dialog', { name: 'Einsendung verwerfen?' });
    await user.click(within(dialog).getByRole('button', { name: 'Verwerfen' }));
    expect(await screen.findByText('Verworfen')).toBeTruthy();
    expect(await view().findByText('Keine offenen Einsendungen.')).toBeTruthy();
  });

  it('reports failures of the inbox actions', async () => {
    const { user, links } = await openView();
    const sub = await view().findByRole('listitem', { name: 'Einsendung Nr. 1' });
    links.failNext('revealSubmissionValue', 'quota');
    await user.click(within(sub).getByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText(/zu viele Abrufe/i)).toBeTruthy();
    links.failNext('acceptSubmission', 'invalid');
    await user.click(within(sub).getByRole('button', { name: 'Übernehmen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Übernehmen' }));
    links.failNext('discardSubmission', 'unavailable');
    await user.click(within(sub).getByRole('button', { name: 'Verwerfen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Verwerfen' }));
    await waitFor(() => {
      expect(links.accepted).toEqual([]);
    });
  });

  it('creates a request link that goes to the clipboard, never into the view', async () => {
    const { user, links } = await openView();
    await user.click(await view().findByRole('button', { name: 'Neue Anfrage' }));
    const dialog = await screen.findByRole('dialog', { name: 'Neue Anfrage' });
    await expectAccessible();
    await user.type(within(dialog).getByRole('textbox', { name: 'Wofür (sieht der Absender)' }), 'WLAN');
    const fields = within(dialog).getByRole('textbox', { name: /Felder/ });
    await user.clear(fields);
    await user.type(fields, 'SSID{enter}Schlüssel*');
    await user.selectOptions(within(dialog).getByRole('combobox', { name: 'Gültig für' }), '24');
    await user.clear(within(dialog).getByRole('spinbutton'));
    await user.type(within(dialog).getByRole('spinbutton'), '2');
    await user.type(within(dialog).getByLabelText(/Passwort/), 'lang genug');
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    expect(await screen.findByText(/Link kopiert/)).toBeTruthy();
    expect(links.copied).toHaveLength(1);
    expect(findInDom(links.copied[0] as string).text).toBe(false);
    expect(await view().findByText('WLAN')).toBeTruthy();
  });

  it('reports a request that is refused and closes on cancel', async () => {
    const { user, links } = await openView();
    await user.click(await view().findByRole('button', { name: 'Neue Anfrage' }));
    let dialog = await screen.findByRole('dialog');
    links.failNext('createRequestLink', 'invalid');
    await user.type(within(dialog).getByRole('textbox', { name: /Wofür/ }), 'x');
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    expect(await screen.findByText(/ungültig|nicht gültig|abgelehnt/i)).toBeTruthy();
    expect(links.copied).toHaveLength(0);
    await user.selectOptions(within(dialog).getByRole('combobox', { name: 'Zieltresor' }), within(dialog).getAllByRole('option')[0]!);
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    dialog = await screen.findByRole('region', { name: 'Anfragen und Links' });
    expect(dialog).toBeTruthy();
  });

  it('lists request and share links and revokes after asking', async () => {
    const { user, links } = await openView();
    expect(await view().findByText('Anfrage lässt sich nicht öffnen')).toBeTruthy();
    expect(view().getByText(/1 von 2 Abrufen, 0 Fehlversuche/)).toBeTruthy();
    expect(view().getByText(/zuletzt abgerufen/)).toBeTruthy();
    const revokes = view().getAllByRole('button', { name: 'Widerrufen' });
    expect(revokes).toHaveLength(2); // the active request and the active share; used and consumed have none
    await user.click(revokes[0]!);
    let dialog = await screen.findByRole('dialog', { name: 'Link widerrufen?' });
    await user.click(within(dialog).getByRole('button', { name: 'Widerrufen' }));
    expect(await screen.findByText('Widerrufen', { selector: '[role="status"] *, [role="status"]' })).toBeTruthy();
    await waitFor(async () => {
      expect((await links.listRequestLinks()).find((l) => l.id === 'r2')?.state).toBe('revoked');
    });
    links.failNext('revokeShareLink', 'unavailable');
    await user.click(view().getAllByRole('button', { name: 'Widerrufen' }).at(-1)!);
    dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Widerrufen' }));
    expect(await screen.findByText(/nicht erreichbar/i)).toBeTruthy();
  });

  it('shows errors of the lists with a retry', async () => {
    const { user } = await openView((links) => {
      links.failNext('getRequestInbox', 'unavailable');
      links.failNext('listRequestLinks', 'unavailable');
      links.failNext('listShareLinks', 'unavailable');
    });
    const retries = await view().findAllByRole('button', { name: /erneut/i });
    expect(retries).toHaveLength(3);
    for (const r of retries) {
      await user.click(r);
    }
    expect(await view().findByText('Einsendung Nr. 1')).toBeTruthy();
  });

  it('says when there are no links', async () => {
    await openView((links) => {
      links.clear();
    });
    expect(await view().findByText('Keine Anfrage-Links.')).toBeTruthy();
    expect(view().getByText(/Keine Freigabe-Links/)).toBeTruthy();
    expect(view().getByText('Keine offenen Einsendungen.')).toBeTruthy();
    await expectAccessible();
  });

  it('offers no import into a vault the device cannot write and names an unknown vault', async () => {
    const { user } = await openView((links) => {
      links.inboxWritable = false;
      links.inboxVaultName = null;
    });
    expect(await view().findByText('Dieses Gerät kann den Zieltresor nicht schreiben.')).toBeTruthy();
    expect(view().getByText(/Tresor auf diesem Gerät nicht verfügbar/)).toBeTruthy();
    expect(view().queryByRole('button', { name: 'Übernehmen' })).toBeNull();
    // Cancelled confirmations change nothing.
    await user.click(view().getAllByRole('button', { name: 'Verwerfen' })[0]!);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Abbrechen' }));
    await user.click(view().getAllByRole('button', { name: 'Widerrufen' })[0]!);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(view().getByRole('listitem', { name: 'Einsendung Nr. 1' })).toBeTruthy();
  });

  it('names an unknown target vault when importing', async () => {
    const { user } = await openView((links) => {
      links.inboxVaultName = null;
    });
    await user.click((await view().findAllByRole('button', { name: 'Übernehmen' }))[0]!);
    expect(await screen.findByText(/„Tresor auf diesem Gerät nicht verfügbar“/)).toBeTruthy();
  });

  it('creates no request without a writable vault and renders nothing without links', async () => {
    const backend = new FakeBackend({ locked: false });
    const user = (await import('@testing-library/user-event')).default.setup();
    renderWithBackend(<LinksView links={backend.links as FakeLinks} vaults={[]} onChanged={() => undefined} />, backend);
    await user.click(await screen.findByRole('button', { name: 'Neue Anfrage' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(within(dialog).getByRole('combobox', { name: 'Zieltresor' })).queryAllByRole('option')).toHaveLength(0);
    const empty = renderWithBackend(<LinksSection vaults={[]} onChanged={() => undefined} />, new FakeBackend({ locked: false, links: false }));
    expect(empty.container.textContent).toBe('');
  });

  it('is absent without links', async () => {
    await renderApp({ links: false });
    expect(nav().queryByRole('button', { name: 'Anfragen und Links' })).toBeNull();
  });

  it('parses field lines', () => {
    expect(parseFields(' SSID \n\nKey *\n*\nPIN*')).toEqual([
      { name: 'SSID', concealed: false },
      { name: 'Key', concealed: true },
      { name: 'PIN', concealed: true },
    ]);
  });
});
