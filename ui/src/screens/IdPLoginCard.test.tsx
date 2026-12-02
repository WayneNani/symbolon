import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import { FakeIdP } from '../backend/fake-idp';
import { expectAccessible, renderWithBackend } from '../test/helpers';
import { IdPLoginCard, IdPLoginSection } from './IdPLoginCard';

const NOW = Date.parse('2026-12-02T10:00:00Z');
const REGION = { name: 'Anmeldung bei Organisationen' };
const card = () => within(screen.getByRole('region', REGION));

function setup(prepare: (idp: FakeIdP) => void = () => undefined) {
  const backend = new FakeBackend({ locked: false, now: () => NOW });
  const idp = backend.idp as FakeIdP;
  prepare(idp);
  const user = userEvent.setup();
  renderWithBackend(<IdPLoginSection />, backend);
  return { user, idp, backend, shown: screen.findByRole('region', REGION) };
}

describe('IdPLoginCard', () => {
  it('logs in at the IdP of an org in the system browser', async () => {
    const { user, idp, shown } = setup((i) => {
      i.hold = true;
    });
    await shown;
    expect(await card().findByText('Firma')).toBeTruthy();
    expect(card().getByText('Anmeldung nötig')).toBeTruthy();
    expect(card().getByText('https://login.example.org')).toBeTruthy();
    await expectAccessible();
    await user.click(card().getByRole('button', { name: 'Im Browser anmelden' }));
    expect(await card().findByText('Warte auf die Anmeldung im Browser …')).toBeTruthy();
    idp.finish();
    expect(await screen.findByText('Angemeldet bei Firma, gültig bis 02.12.2026.')).toBeTruthy(); // nothing else to say
    await waitFor(() => {
      expect(card().getByText('angemeldet')).toBeTruthy();
    });
    expect(card().getByText('Gültig bis 02.12.2026')).toBeTruthy();
    idp.finish(); // nothing waits
  });

  it('cancels a waiting login and warns about an unenforced policy and another IdP account', async () => {
    const { user, idp, shown } = setup((i) => {
      i.hold = true;
    });
    await shown;
    await user.click(await card().findByRole('button', { name: 'Im Browser anmelden' }));
    await user.click(await card().findByRole('button', { name: 'Abbrechen' }));
    expect(await screen.findByText('Anmeldung abgebrochen oder abgelaufen.')).toBeTruthy();
    idp.hold = false;
    idp.result = { enforced: false, subjectChanged: true };
    await user.click(await card().findByRole('button', { name: 'Im Browser anmelden' }));
    expect(await screen.findByText(/Der Server prüft die Richtlinie noch nicht/)).toBeTruthy();
    expect(screen.getByText(/ein anderes als bei der letzten Anmeldung/)).toBeTruthy();
  });

  it('shows failures and hides itself without orgs or backend', async () => {
    const { user, idp, shown } = setup();
    await shown;
    await card().findByText('Firma');
    idp.fail = 'unavailable';
    await user.click(card().getByRole('button', { name: 'Im Browser anmelden' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    idp.hold = true;
    await user.click(card().getByRole('button', { name: 'Im Browser anmelden' }));
    idp.fail = 'locked';
    await user.click(await card().findByRole('button', { name: 'Abbrechen' }));
    expect(await screen.findByText('Symbolon ist gesperrt.')).toBeTruthy();
    await expect(idp.idpLogin('org-1')).rejects.toMatchObject({ code: 'invalid' });
    await expect(idp.idpLogin('nope')).rejects.toMatchObject({ code: 'not-found' });
  });

  it('reports a list that does not load and is empty without orgs', async () => {
    const { shown } = setup((i) => {
      i.fail = 'unavailable';
    });
    await shown;
    expect(await card().findByRole('button', { name: /erneut/i })).toBeTruthy();
    const none = new FakeIdP(() => false, () => NOW, []);
    const { container } = renderWithBackend(<IdPLoginCard idp={none} />);
    await waitFor(() => {
      expect(container.textContent).toBe('');
    });
    const locked = new FakeIdP(() => true, () => NOW);
    await expect(locked.listIdPOrgs()).rejects.toMatchObject({ code: 'locked' });
    const without = renderWithBackend(<IdPLoginSection />, new FakeBackend({ locked: false, idp: false }));
    expect(without.container.textContent).toBe('');
  });
});
