import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { PasskeyChoice, PasskeyCreation, PasskeyPrompt, PasskeySignIn, PasskeyTarget } from '../backend/browser-types';
import type { FakeBrowser } from '../backend/fake-browser';
import { FakeBackend, type FakeOptions } from '../backend/fake';
import { BackendError } from '../backend/types';
import { ARM_MS } from '../lib/useArmed';
import { expectAccessible } from '../test/helpers';
import { RETURN_MS } from './PasskeyDialog';

const mine: PasskeyChoice = { itemId: 'i1', credentialId: 'c1', account: 'kim@example.org', title: 'Example', vault: 'Persönlich', foreign: false };
const shared: PasskeyChoice = { ...mine, itemId: 'i2', credentialId: 'c2', vault: 'Familie', foreign: true };
const site = { rpId: 'example.org', host: 'example.org', verify: '', unverifiable: false };
const login: PasskeyTarget = { id: 't1', title: 'Example', username: 'kim@example.org', vault: 'Persönlich', shared: false, suggested: true };
const personal: PasskeyTarget = { id: 'v1', title: '', username: '', vault: 'Persönlich', shared: false, suggested: false };
const family: PasskeyTarget = { ...personal, id: 'v2', vault: 'Familie', shared: true };

const blank: PasskeyPrompt = { id: '1', kind: 'loading', browser: 'firefox', rpId: 'example.org', itemId: '', signIn: null, creation: null, maybeSaved: false, verified: false, keyTries: 0 };
const signIn = (fields: Partial<PasskeySignIn> = {}): PasskeyPrompt => ({ ...blank, kind: 'sign-in', signIn: { ...site, choices: [mine], ...fields } });
const create = (fields: Partial<PasskeyCreation> = {}): PasskeyPrompt => ({
  ...blank,
  kind: 'create',
  creation: { ...site, account: 'kim@example.org', excluded: false, existing: null, items: [login], vaults: [personal, family], ...fields },
});

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const pass = (ms: number) => {
  act(() => {
    vi.advanceTimersByTime(ms);
  });
};
const button = (name: string) => screen.getByRole<HTMLButtonElement>('button', { name });
/** Lets confirming and saving wait until the returned function is called. */
const hold = (browser: FakeBrowser) => {
  let go: () => void = () => undefined;
  browser.passkeyWait = new Promise((resolve) => {
    go = resolve;
  });
  return () =>
    act(async () => {
      go();
      await browser.passkeyWait;
    });
};
const ELSEWHERE = 'Anderen Schlüssel oder Gerät benutzen';

async function open(prompt: PasskeyPrompt, options: FakeOptions = {}) {
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
  const backend = new FakeBackend({ locked: false, info: { preview: false }, ...options });
  const browser = backend.browser!;
  render(<App backend={backend} />);
  await screen.findByRole('heading', { name: options.locked === true ? 'Symbolon ist gesperrt' : 'Alle Einträge' });
  const show = (next: PasskeyPrompt | null) => {
    act(() => {
      browser.showPasskey(next);
    });
  };
  show(prompt);
  return { user, backend, browser, show };
}

/** Waits for the dialog, until Radix lets clicks through to it (one render later) and until its buttons are enabled. */
async function ready(name: string) {
  const dialog = await screen.findByRole('dialog', { name });
  await waitFor(() => {
    expect(dialog.style.pointerEvents).toBe('auto');
  });
  pass(ARM_MS);
  return dialog;
}

describe('signing in with a passkey', () => {
  it('shows the one passkey, has the focus on no button and is armed after a second', async () => {
    const { user, browser } = await open(signIn());
    const dialog = await screen.findByRole('dialog', { name: 'Mit Passkey anmelden?' });
    for (const text of ['example.org', 'kim@example.org', 'Example · Persönlich', 'Firefox']) {
      expect(dialog.textContent).toContain(text);
    }
    expect(dialog.textContent).not.toContain('Andere können');
    expect(document.activeElement).toBe(dialog);
    expect(button('Anmelden').disabled).toBe(true);
    await expectAccessible();
    pass(ARM_MS);
    await user.click(button('Anmelden'));
    expect(browser.passkeyAnswers).toEqual([['confirm', 'i1', 'c1', '']]);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('preselects none of several and warns of a shared vault (PA-11, PA-12)', async () => {
    const { user, browser } = await open(signIn({ choices: [mine, shared], host: 'www.example.org' }));
    const dialog = await ready('Mit Passkey anmelden?');
    expect(dialog.textContent).toContain('example.org (auf www.example.org)');
    expect(button('Anmelden').disabled).toBe(true);
    fireEvent.submit(dialog.querySelector('form')!);
    expect(browser.passkeyAnswers).toEqual([]);
    await user.click(screen.getByRole('radio', { description: /Familie \(geteilt\)/ }));
    expect(dialog.textContent).toContain('Andere können oder konnten in „Familie“ schreiben. Prüfe, ob das dein Konto ist.');
    await expectAccessible();
    await user.click(button('Anmelden'));
    expect(browser.passkeyAnswers).toEqual([['confirm', 'i2', 'c2', '']]);
  });

  it('warns of a shared vault also with one passkey', async () => {
    await open(signIn({ choices: [shared] }));
    expect((await ready('Mit Passkey anmelden?')).textContent).toContain('Prüfe, ob das dein Konto ist.');
  });

  it('asks for the PIN of the security key, counts the tries and shows the touch', async () => {
    const { user, browser, show } = await open(signIn({ verify: 'security-key' }), { securityKey: 'enrolled' });
    await ready('Mit Passkey anmelden?');
    const field = () => screen.getByLabelText<HTMLInputElement>('PIN deines Sicherheitsschlüssels');
    expect(document.activeElement).toBe(field());
    expect(button('Anmelden').disabled).toBe(true);
    const wrong = async (left: number) => {
      browser.failPasskey.push('pin-invalid');
      show({ ...signIn({ verify: 'security-key' }), keyTries: left });
      await user.type(field(), '0000');
      await user.click(button('Anmelden'));
    };
    await wrong(7);
    expect((await screen.findByRole('alert')).textContent).toBe('Die PIN stimmt nicht. Noch 7 Versuche, dann sperrt sich der Schlüssel.');
    expect(field().value).toBe('');
    await wrong(0);
    expect(await screen.findByText(/mindestens 4 Zeichen/)).toBeTruthy();
    browser.failPasskey.push('pin-invalid');
    await user.type(field(), '0000');
    vi.spyOn(browser, 'getPasskey').mockRejectedValueOnce(new BackendError('unknown'));
    await user.click(button('Anmelden'));
    expect(await screen.findByText(/mindestens 4 Zeichen/)).toBeTruthy();

    const go = hold(browser);
    browser.failPasskey.push('security-key');
    await user.type(field(), '1234{Enter}');
    expect(button('Berühre den Sicherheitsschlüssel …').disabled).toBe(true);
    await go();
    expect((await screen.findByRole('alert')).textContent).toContain('Sicherheitsschlüssel');
  });

  it('asks for the PIN of this computer and says what the chip says', async () => {
    const { user, backend, browser } = await open(signIn({ verify: 'tpm2' }), { tpm: {} });
    await ready('Mit Passkey anmelden?');
    const enter = async () => {
      await user.type(screen.getByLabelText('PIN für den TPM-Chip'), '123456');
      await user.click(button('Anmelden'));
    };
    const status = vi.spyOn(backend.tpm!, 'getTPM');
    const chip = { available: true, problem: null, minPin: 6, limited: true, attemptsLeft: 30 };
    browser.failPasskey = ['tpm-pin', 'tpm-pin', 'tpm-locked'];
    status.mockResolvedValueOnce(chip);
    await enter();
    expect((await screen.findByRole('alert')).textContent).toBe('Die PIN stimmt nicht. Noch 30 Versuche, dann sperrt der TPM-Chip.');
    status.mockRejectedValueOnce(new BackendError('unknown'));
    await enter();
    expect(await screen.findByText('Die PIN stimmt nicht. Bitte erneut eingeben.')).toBeTruthy();
    const go = hold(browser);
    await enter();
    expect(button('Einen Moment …').disabled).toBe(true);
    await go();
    expect(await screen.findByText(/Zu viele falsche PINs/)).toBeTruthy();
  });

  it('asks for a PIN that turns out to be needed', async () => {
    const { user, browser } = await open(signIn({ verify: 'secure-enclave' }));
    await ready('Mit Passkey anmelden?');
    browser.failPasskey = ['cancelled', 'pin-required', 'unavailable'];
    await user.click(button('Anmelden'));
    expect((await screen.findByRole('alert')).textContent).toBe('Abgebrochen.');
    await user.click(button('Anmelden'));
    await user.type(await screen.findByLabelText('PIN deines Sicherheitsschlüssels'), '1{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
  });

  it('says that the item changed', async () => {
    const { user, browser } = await open(signIn());
    await ready('Mit Passkey anmelden?');
    browser.failPasskey = ['not-found'];
    await user.click(button('Anmelden'));
    expect((await screen.findByRole('alert')).textContent).toBe('Der Eintrag hat sich geändert. Du bist nicht angemeldet. Fang auf der Webseite noch einmal an.');
  });

  it('offers other ways when this device cannot verify the user (PA-5)', async () => {
    const { user, browser, show } = await open(signIn({ unverifiable: true }));
    const dialog = await ready('Hier reicht dein Schloss nicht');
    expect(dialog.textContent).toContain('Diese Seite verlangt eine PIN oder einen Fingerabdruck.');
    expect(screen.queryByRole('button', { name: 'Anmelden' })).toBeNull();
    await user.keyboard('{Escape}');
    show({ ...create({ unverifiable: true }), id: '2' });
    await ready('Hier reicht dein Schloss nicht');
    await user.click(button('Abbrechen'));
    expect(browser.passkeyAnswers).toEqual([['dismiss', 'cancelled'], ['dismiss', 'cancelled']]);
  });
});

describe('leaving a passkey prompt', () => {
  it('asks the user to go back only if the window is still in front', async () => {
    const focus = vi.spyOn(document, 'hasFocus').mockReturnValue(true);
    const { user, browser, show } = await open(signIn());
    await ready('Mit Passkey anmelden?');
    await user.click(button(ELSEWHERE));
    expect(browser.passkeyAnswers).toEqual([['dismiss', 'elsewhere']]);
    expect(screen.queryByRole('dialog')).toBeNull();
    pass(RETURN_MS);
    expect((await ready('Geh zurück zum Browser')).textContent).toContain('Dort geht es weiter.');
    await expectAccessible();
    await user.click(button('Verstanden'));
    expect(screen.queryByRole('dialog')).toBeNull();

    for (const leave of [() => focus.mockReturnValue(false), () => fireEvent.blur(window)]) {
      focus.mockReturnValue(true);
      show({ ...signIn(), id: String(Math.random()) });
      await ready('Mit Passkey anmelden?');
      await user.click(button(ELSEWHERE));
      act(() => {
        leave();
      });
      pass(RETURN_MS);
      expect(screen.queryByRole('dialog')).toBeNull();
    }
    focus.mockReturnValue(true);
    show({ ...signIn(), id: 'x' });
    await ready('Mit Passkey anmelden?');
    await user.keyboard('{Escape}');
    expect(browser.passkeyAnswers.at(-1)).toEqual(['dismiss', 'cancelled']);
    pass(RETURN_MS);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('closes with the request, also when the answer comes too late', async () => {
    const { user, browser, show } = await open(signIn());
    await ready('Mit Passkey anmelden?');
    show(null);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    show({ ...signIn(), id: '2' });
    await ready('Mit Passkey anmelden?');
    vi.spyOn(browser, 'dismissPasskey').mockRejectedValueOnce(new BackendError('not-found'));
    await user.click(button('Abbrechen'));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it.each([
    ['sign-in', signIn({ verify: 'tpm2' }), 'Mit Passkey anmelden?', 'Anmelden'],
    ['creation', create({ verify: 'tpm2' }), 'Passkey speichern?', 'Passkey speichern'],
    ['notice', create({ excluded: true }), 'Hier ist schon ein Passkey', 'Verstanden'],
  ])('keeps a %s that ended until the user closes it, and only then shows the next one', async (_, prompt, title, submit) => {
    const { user, browser, show } = await open(prompt, { tpm: {} });
    await ready(title);
    show({ ...signIn({ rpId: 'example.net', host: 'example.net' }), id: '2', rpId: 'example.net' });
    expect((await screen.findByRole('alert')).textContent).toBe('Diese Frage ist nicht mehr offen. Nach „Schließen“ kommt die nächste.');
    expect(screen.getByRole('dialog', { name: title }).textContent).toContain('example.org');
    expect(button(submit).disabled).toBe(true);
    expect(screen.queryByRole('button', { name: ELSEWHERE })).toBeNull();
    await user.click(button('Schließen'));
    expect(screen.getByRole('dialog').textContent).toContain('example.net');
    expect(button('Anmelden').disabled).toBe(true);
    expect(browser.passkeyAnswers).toEqual([]);
  });

  it('goes on by itself from loading to the question, and shows what is left of another request only after a click', async () => {
    const { user, show } = await open({ ...blank, rpId: '' });
    await ready('Symbolon lädt deine Einträge');
    show({ ...signIn(), id: '2' });
    await ready('Mit Passkey anmelden?');
    expect(screen.queryByRole('alert')).toBeNull();
    show({ ...blank, id: '3', kind: 'orphan', rpId: 'example.net' });
    await screen.findByRole('alert');
    await user.click(button('Schließen'));
    expect(screen.getByRole('dialog', { name: 'Die Webseite hat abgebrochen' })).toBeTruthy();
  });

  it('says that the page gave up, and takes no key that was meant for the PIN (BX-46)', async () => {
    const { user, browser, show } = await open(signIn({ verify: 'tpm2' }), { tpm: {} });
    await ready('Mit Passkey anmelden?');
    await user.type(screen.getByLabelText('PIN für den TPM-Chip'), '12');
    show({ ...blank, id: '2', kind: 'orphan' });
    const dialog = await screen.findByRole('dialog', { name: 'Die Webseite hat abgebrochen' });
    expect(document.activeElement).toBe(dialog);
    pass(ARM_MS);
    await user.keyboard('34 {Enter}');
    expect(screen.getByRole('dialog', { name: 'Die Webseite hat abgebrochen' })).toBeTruthy();
    expect(browser.passkeyAnswers).toEqual([]);
    await expectAccessible();
  });

  it('shows nothing for a prompt without its content', async () => {
    const { show } = await open({ ...blank, kind: 'sign-in' });
    show({ ...blank, id: '2', kind: 'create' });
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

describe('after an unlock for a browser', () => {
  it('asks on the lock screen without naming a site (BX-47)', async () => {
    const { user, browser } = await open({ ...blank, kind: 'unlock', rpId: '' }, { locked: true });
    expect((await screen.findByText('Dein Browser fragt nach einem Passkey. Entsperre, um weiterzumachen.')).getAttribute('role')).toBe('status');
    await expectAccessible();
    await user.click(button('Nicht jetzt, im Browser weitermachen'));
    expect(browser.passkeyAnswers).toEqual([['dismiss', 'elsewhere']]);
    expect(screen.queryByText(/Dein Browser fragt/)).toBeNull();
  });

  it('leaves the request that waits now, not one that ended before', async () => {
    const { user, browser, show } = await open({ ...blank, kind: 'unlock', rpId: '' }, { locked: true });
    await screen.findByText(/Dein Browser fragt/);
    show({ ...blank, id: '2', kind: 'unlock', rpId: '' });
    await act(() => Promise.resolve());
    await user.click(button('Nicht jetzt, im Browser weitermachen'));
    expect(browser.passkeyAnswers).toEqual([['dismiss', 'elsewhere']]);
  });

  it('asks the user to go back when the app does not take the request', async () => {
    vi.spyOn(document, 'hasFocus').mockReturnValue(true);
    const { show } = await open({ ...blank, rpId: '' });
    await ready('Symbolon lädt deine Einträge');
    show(null);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    pass(RETURN_MS);
    await ready('Geh zurück zum Browser');
  });

  it('shows that it loads', async () => {
    const { user, browser } = await open({ ...blank, rpId: '' });
    const dialog = await ready('Symbolon lädt deine Einträge');
    expect(dialog.textContent).toContain('Einen Moment …');
    await expectAccessible();
    await user.click(button('Im Browser weitermachen'));
    await waitFor(() => {
      expect(browser.passkeyAnswers).toEqual([['dismiss', 'elsewhere']]);
    });
  });
});

describe('saving a passkey', () => {
  it('suggests the login of the account', async () => {
    const { user, browser } = await open(create());
    const dialog = await ready('Passkey speichern?');
    expect(dialog.textContent).toContain('Konto: kim@example.org · Firefox');
    expect(screen.getByRole<HTMLInputElement>('radio', { name: 'Example · kim@example.org' }).checked).toBe(true);
    await expectAccessible();
    await user.click(button('Passkey speichern'));
    expect(browser.passkeyAnswers).toEqual([['save', 't1', '']]);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('saves into a new item, says what sharing means and what stays (PA-9, PA-11)', async () => {
    const other = { ...login, id: 't2', username: '', suggested: false };
    const { user, browser } = await open(create({ items: [other], existing: mine }));
    const dialog = await ready('Passkey speichern?');
    expect(dialog.textContent).toContain('In Example · Persönlich ist schon ein Passkey für dieses Konto. Er bleibt.');
    const fresh = screen.getAllByRole<HTMLInputElement>('radio', { name: 'Neuer Eintrag' });
    expect(fresh.map((r) => r.checked)).toEqual([true, false]);
    expect(dialog.textContent).not.toContain('ist geteilt');
    await user.click(screen.getByRole('radio', { name: 'Example' }));
    expect(fresh.map((r) => r.checked)).toEqual([false, false]);
    await user.click(fresh[1]!);
    expect(dialog.textContent).toContain('„Familie“ ist geteilt. Alle, die den Eintrag sehen, können sich damit anmelden.');
    await user.click(button('Passkey speichern'));
    expect(browser.passkeyAnswers).toEqual([['save', 'v2', '']]);
  });

  it('preselects no shared vault (PA-11)', async () => {
    const { browser } = await open(create({ items: [], vaults: [family] }));
    const dialog = await ready('Passkey speichern?');
    expect(screen.getByRole<HTMLInputElement>('radio', { name: 'Neuer Eintrag' }).checked).toBe(false);
    expect(button('Passkey speichern').disabled).toBe(true);
    fireEvent.submit(dialog.querySelector('form')!);
    expect(browser.passkeyAnswers).toEqual([]);
  });

  it('tells the user first that there is one already (PA-10)', async () => {
    const { user, browser, show } = await open(create({ excluded: true, existing: mine }));
    const dialog = await ready('Hier ist schon ein Passkey');
    expect(dialog.textContent).toContain('Für dieses Konto ist schon einer gespeichert: Example · Persönlich.');
    expect(browser.passkeyAnswers).toEqual([]);
    await user.click(button('Verstanden'));
    show({ ...create({ excluded: true, existing: mine }), id: '2' });
    await ready('Hier ist schon ein Passkey');
    await user.click(button(ELSEWHERE));
    show({ ...create({ excluded: true, existing: mine }), id: '3' });
    await ready('Hier ist schon ein Passkey');
    await user.keyboard('{Escape}');
    expect(browser.passkeyAnswers).toEqual([['dismiss', 'exists'], ['dismiss', 'elsewhere'], ['dismiss', 'cancelled']]);
  });

  it('keeps the choice when the item changed', async () => {
    const { user, browser } = await open(create());
    await ready('Passkey speichern?');
    for (const code of ['changed', 'not-found'] as const) {
      browser.failPasskey = [code];
      await user.click(button('Passkey speichern'));
      expect((await screen.findByRole('alert')).textContent).toContain('Es wurde nichts gespeichert.');
    }
    expect(screen.getByRole('dialog', { name: 'Passkey speichern?' })).toBeTruthy();
  });

  it('says that the outcome is open and tries again with the same choice, without a PIN (PA-9)', async () => {
    const asked = create({ verify: 'tpm2' });
    const { user, browser, show } = await open(asked);
    await ready('Passkey speichern?');
    await user.click(screen.getAllByRole('radio', { name: 'Neuer Eintrag' })[0]!);
    browser.failPasskey = ['unavailable'];
    await user.type(screen.getByLabelText('PIN für den TPM-Chip'), '1{Enter}');
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    show({ ...asked, maybeSaved: true, verified: true });
    await screen.findByRole('button', { name: 'Erneut versuchen' });
    const dialog = await ready('Passkey speichern?');
    expect(dialog.textContent).toContain('kann im Tresor einer liegen, den die Webseite nicht kennt');
    expect(screen.queryByLabelText('PIN für den TPM-Chip')).toBeNull();
    await expectAccessible();
    await user.click(button('Erneut versuchen'));
    expect(browser.passkeyAnswers).toEqual([['save', 'v1', '1'], ['save', 'v1', '']]);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('asks for no PIN again once it was right, also when nothing was saved (PA-5)', async () => {
    const asked = create({ verify: 'tpm2' });
    const { user, browser, show } = await open(asked);
    await ready('Passkey speichern?');
    browser.failPasskey = ['tpm-pin', 'changed'];
    const field = () => screen.queryByLabelText('PIN für den TPM-Chip');
    await user.type(field()!, '0{Enter}');
    await screen.findByText(/Die PIN stimmt nicht/);
    expect(field()).not.toBeNull();
    await user.type(field()!, '1{Enter}');
    show({ ...asked, verified: true });
    expect((await screen.findByRole('alert')).textContent).toContain('Es wurde nichts gespeichert.');
    await waitFor(() => {
      expect(field()).toBeNull();
    });
    await user.click(screen.getAllByRole('radio', { name: 'Neuer Eintrag' })[0]!);
    await user.click(button('Passkey speichern'));
    expect(browser.passkeyAnswers).toEqual([['save', 't1', '0'], ['save', 't1', '1'], ['save', 'v1', '']]);
  });

  it('can be left while it saves, and then says what came of it (PA-9)', async () => {
    const { user, browser, show } = await open(create());
    await ready('Passkey speichern?');
    const go = hold(browser);
    browser.failPasskey = ['unavailable'];
    await user.click(button('Passkey speichern'));
    await user.keyboard('{Escape}');
    expect(browser.passkeyAnswers).toEqual([['save', 't1', ''], ['dismiss', 'cancelled']]);
    await go();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByText('Der Dienst ist gerade nicht erreichbar.')).toBeNull();
    show({ ...blank, id: '2', kind: 'orphan', maybeSaved: true });
    const dialog = await ready('Vielleicht doch gespeichert');
    expect(dialog.textContent).toContain('Im Tresor kann ein Passkey liegen, den die Webseite nicht kennt.');
    await expectAccessible();
    await user.click(button('Verstanden'));
    await waitFor(() => {
      expect(browser.passkeyAnswers.at(-1)).toEqual(['dismiss', 'cancelled']);
    });
  });

  it('removes or keeps a passkey that the page does not know (PA-9)', async () => {
    const orphan: PasskeyPrompt = { ...blank, kind: 'orphan', itemId: 'i9' };
    const { user, backend, browser, show } = await open(orphan);
    const remove = vi.spyOn(backend, 'removePasskey').mockRejectedValueOnce(new BackendError('unavailable')).mockResolvedValue();
    expect((await ready('Die Webseite kennt ihn nicht')).textContent).toContain('example.org');
    await expectAccessible();
    await user.click(button('Passkey entfernen'));
    expect((await screen.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    await user.click(button('Passkey entfernen'));
    await waitFor(() => {
      expect(browser.passkeyAnswers).toEqual([['dismiss', 'cancelled']]);
    });
    expect(remove).toHaveBeenLastCalledWith('i9');
    show({ ...orphan, id: '2' });
    await ready('Die Webseite kennt ihn nicht');
    await user.click(button('Behalten'));
    expect(remove).toHaveBeenCalledTimes(2);
  });
});
