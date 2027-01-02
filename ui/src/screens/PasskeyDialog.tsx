import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import type { BrowserBackend, PasskeyCreation, PasskeyDismissal, PasskeyPrompt, PasskeySignIn, PasskeySite } from '../backend/browser-types';
import { useBackend } from '../backend/context';
import type { BackendErrorCode } from '../backend/types';
import { Working } from '../components/common';
import { Choice, FormDialog } from '../components/formdialog';
import { Button } from '../components/ui/button';
import { useI18n, type MessageKey } from '../i18n';
import { QuestionEnded, useQuestion } from '../lib/useQuestion';

/** Time for the window to step back after an answer, before the app asks the user to go back to the browser. */
export const RETURN_MS = 700;

/** Mounts the passkey dialog where the backend has the extension channel (MainView: only while unlocked). */
export function PasskeyMount({ onChanged }: { onChanged: () => void }) {
  const browser = useBackend().browser;
  return browser === undefined ? null : <PasskeyHost browser={browser} onChanged={onChanged} />;
}

/** The question after the unlock notices, and what is left of a request, belong to what was on the screen. */
const follows = (next: PasskeyPrompt, shown: PasskeyPrompt) =>
  shown.kind === 'unlock' || shown.kind === 'loading' || (next.kind === 'orphan' && next.rpId === shown.rpId);

function usePrompt(browser: BrowserBackend) {
  const load = useCallback(() => browser.getPasskey(), [browser]);
  const subscribe = useCallback((changed: () => void) => browser.onPasskey(changed), [browser]);
  const { question: prompt, ended, done } = useQuestion(load, subscribe, follows);
  /** Closes the prompt. One that ended in the meantime is "not-found": nothing to do. */
  const dismiss = (id: string, result: PasskeyDismissal) => {
    done(id);
    browser.dismissPasskey(id, result).catch(() => undefined);
  };
  return { prompt, ended, done, dismiss };
}

/**
 * Shows a page's passkey request (spec/14 BX-46). The backend owns its timeout and ends it when the page does; the answer is
 * given here only.
 */
function PasskeyHost({ browser, onChanged }: { browser: BrowserBackend; onChanged: () => void }) {
  const { prompt, ended, done, dismiss } = usePrompt(browser);
  const [left, setLeft] = useState(false);
  const back = useCallback(() => {
    setLeft(false);
  }, []);
  // Without an answer of the user the window does not step back, so the notice asks them to go back.
  const loaded = useCallback(() => {
    setLeft(true);
  }, []);

  if (prompt === null || prompt.kind === 'unlock') {
    return left ? <ReturnNotice onClose={back} /> : null;
  }
  const leave = (result: PasskeyDismissal) => {
    dismiss(prompt.id, result);
    setLeft(result === 'elsewhere');
  };
  const answered = () => {
    done(prompt.id);
    setLeft(false);
    onChanged();
  };
  const views: Record<Exclude<PasskeyPrompt['kind'], 'unlock'>, () => ReactNode> = {
    loading: () => <LoadingDialog onLeave={leave} onGone={loaded} />,
    'sign-in': () => prompt.signIn && <SignInDialog browser={browser} prompt={prompt} offer={prompt.signIn} onDone={answered} onLeave={leave} />,
    create: () => prompt.creation && <CreateDialog browser={browser} prompt={prompt} offer={prompt.creation} onDone={answered} onLeave={leave} />,
    orphan: () => <OrphanDialog prompt={prompt} onLeave={leave} onChanged={onChanged} />,
  };
  return <QuestionEnded key={prompt.id} value={ended}>{views[prompt.kind]()}</QuestionEnded>;
}

/** On the lock screen: a browser waits for the unlock (BX-47). No site is named, because nothing is checked yet. */
export function PasskeyUnlockHint() {
  const browser = useBackend().browser;
  return browser === undefined ? null : <UnlockHint browser={browser} />;
}

function UnlockHint({ browser }: { browser: BrowserBackend }) {
  const { t } = useI18n();
  const { prompt, dismiss } = usePrompt(browser);
  if (prompt?.kind !== 'unlock') {
    return null;
  }
  return (
    <div className="flex w-full flex-col gap-2 rounded-lg bg-accent-soft px-3 py-2">
      <p role="status" className="m-0 text-sm">
        {t('passkey.unlock.hint')}
      </p>
      <Button
        onClick={() => {
          dismiss(prompt.id, 'elsewhere');
        }}
      >
        {t('passkey.unlock.leave')}
      </Button>
    </div>
  );
}

type Leave = (result: PasskeyDismissal) => void;

/** A dialog that only says something: its button and closing it are the same unless `onDismiss` says otherwise. */
function Notice({ title, site, button, extra, onClose, onDismiss = onClose, children }: {
  title: MessageKey;
  site: string;
  button: MessageKey;
  extra?: ReactNode;
  onClose: () => void;
  onDismiss?: () => void;
  children?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <FormDialog
      guarded
      title={t(title)}
      description={site}
      submit={t(button)}
      cancel={null}
      extra={extra}
      send={() => Promise.resolve().then(onClose)}
      onClose={onDismiss}
    >
      {children}
    </FormDialog>
  );
}

function Warning({ children }: { children: ReactNode }) {
  return <p className="m-0 rounded-lg bg-warn-soft px-3 py-2 text-[13px] text-warn">{children}</p>;
}

function Elsewhere({ onLeave }: { onLeave: Leave }) {
  const { t } = useI18n();
  return (
    <Button
      variant="ghost"
      onClick={() => {
        onLeave('elsewhere');
      }}
    >
      {t('passkey.elsewhere')}
    </Button>
  );
}

/** Shown only if the window did not step back by itself; it goes as soon as the user leaves. */
function ReturnNotice({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const [shown, setShown] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => {
      if (document.hasFocus()) {
        setShown(true);
      } else {
        onClose();
      }
    }, RETURN_MS);
    window.addEventListener('blur', onClose);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('blur', onClose);
    };
  }, [onClose]);
  return shown ? <Notice title="passkey.return.title" site={t('passkey.return.body')} button="passkey.ok" onClose={onClose} /> : null;
}

function LoadingDialog({ onLeave, onGone }: { onLeave: Leave; onGone: () => void }) {
  const { t } = useI18n();
  useEffect(() => onGone, [onGone]);
  return (
    <Notice
      title="passkey.loading.title"
      site={t('passkey.loading.body')}
      button="passkey.loading.leave"
      onClose={() => {
        onLeave('elsewhere');
      }}
    >
      <Working text={t('passkey.working')} />
    </Notice>
  );
}

interface QuestionProps<O extends PasskeySite> {
  browser: BrowserBackend;
  prompt: PasskeyPrompt;
  offer: O;
  onDone: () => void;
  onLeave: Leave;
}

/**
 * The frame of a question: the site, the check that it asks for (PA-5) and how many more PINs are left. An error that is not
 * about the PIN is for `explain`. Once the question is gone, nothing is said about its answer here.
 */
function Question({ title, submit, ready, answer, explain, children, browser, prompt, offer, onDone, onLeave }: QuestionProps<PasskeySite> & {
  title: MessageKey;
  submit: MessageKey;
  ready: boolean;
  answer: (pin: string) => Promise<void>;
  explain: (code: BackendErrorCode) => string | null;
  children: ReactNode;
}) {
  const { t, tp } = useI18n();
  const { tpm } = useBackend();
  const gone = useRef(false);
  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
    };
  }, []);
  const tries = async (code: BackendErrorCode) => {
    if (code === 'pin-invalid') {
      const left = (await browser.getPasskey())?.keyTries ?? 0;
      return left > 0 ? tp('passkey.pin.wrong', left) : null;
    }
    const chip = await tpm?.getTPM();
    return chip?.problem === null ? tp('lock.tpm.wrong', chip.attemptsLeft) : null;
  };
  const cancel = () => {
    onLeave('cancelled');
  };
  if (offer.unverifiable) {
    return (
      <Notice title="passkey.unverifiable.title" site={offer.rpId} button="confirm.cancel" extra={<Elsewhere onLeave={onLeave} />} onClose={cancel}>
        <p className="m-0">{t('passkey.unverifiable.body')}</p>
        <p className="m-0 text-muted">{t('passkey.unverifiable.hint')}</p>
      </Notice>
    );
  }
  const pins: Partial<Record<string, 'securityKey.pin' | 'lock.tpm.pin'>> = { 'security-key': 'securityKey.pin', tpm2: 'lock.tpm.pin' };
  return (
    <FormDialog
      guarded
      title={t(title)}
      description={offer.host === offer.rpId ? offer.rpId : `${offer.rpId} (${t('passkey.host', { host: offer.host })})`}
      submit={t(submit)}
      waiting={offer.verify === 'security-key' ? undefined : t('passkey.working')}
      pinLabel={pins[offer.verify]}
      pinDone={prompt.verified}
      ready={ready}
      extra={<Elsewhere onLeave={onLeave} />}
      send={(pin) =>
        answer(pin).then(onDone, (error: unknown) => {
          if (!gone.current) {
            throw error;
          }
        })
      }
      explain={(code) => (code === 'pin-invalid' || code === 'tpm-pin' ? tries(code).catch(() => null) : explain(code))}
      onClose={cancel}
    >
      {children}
    </FormDialog>
  );
}

function Account({ name, browser }: { name: string; browser: string }) {
  const { t } = useI18n();
  return (
    <p className="m-0">
      {t('passkey.account')}: <strong className="break-all">{name}</strong> · {t(`browser.kind.${browser}` as MessageKey)}
    </p>
  );
}

/** Signs in: with one passkey it is shown, with more the user picks and nothing is preselected (PA-12). */
function SignInDialog(props: QuestionProps<PasskeySignIn>) {
  const { browser, prompt, offer } = props;
  const { t } = useI18n();
  const only = offer.choices.length === 1 ? offer.choices[0] : undefined;
  const [chosen, setChosen] = useState(only);
  return (
    <Question
      {...props}
      title="passkey.signIn.title"
      submit="passkey.signIn.confirm"
      ready={chosen !== undefined}
      answer={(pin) => browser.confirmPasskey(prompt.id, chosen?.itemId ?? '', chosen?.credentialId ?? '', pin)}
      explain={(code) => t(code === 'not-found' ? 'passkey.signIn.changed' : `error.${code}`)}
    >
      {only !== undefined ? (
        <>
          <Account name={only.account} browser={prompt.browser} />
          <p className="m-0 text-muted">{t('passkey.place', { title: only.title, vault: only.vault })}</p>
        </>
      ) : (
        <>
          <p className="m-0 text-muted">
            {t('passkey.signIn.which')} {t(`browser.kind.${prompt.browser}` as MessageKey)}
          </p>
          {offer.choices.map((c) => (
            <Choice
              key={`${c.itemId} ${c.credentialId}`}
              name="passkey"
              checked={chosen === c}
              title={c.account}
              hint={t(c.foreign ? 'passkey.place.shared' : 'passkey.place', { title: c.title, vault: c.vault })}
              onChoose={() => {
                setChosen(c);
              }}
            />
          ))}
        </>
      )}
      {chosen?.foreign === true && <Warning>{t('passkey.signIn.foreign', { vault: chosen.vault })}</Warning>}
    </Question>
  );
}

/**
 * Saves a new passkey: into a login of the page or into a new item. The login with the same user name is preselected, else the
 * first vault that is not shared (PA-11). It never replaces a passkey (PA-9).
 */
function CreateDialog(props: QuestionProps<PasskeyCreation>) {
  const { browser, prompt, offer, onLeave } = props;
  const { t } = useI18n();
  const [target, setTarget] = useState(offer.items.find((i) => i.suggested) ?? offer.vaults.find((v) => !v.shared));
  const targets = [
    ...offer.items.map((i) => ({ target: i, title: i.username === '' ? i.title : `${i.title} · ${i.username}`, hint: t('passkey.create.item', { vault: i.vault }) })),
    ...offer.vaults.map((v) => ({ target: v, title: t('passkey.create.new'), hint: v.vault })),
  ];
  const place = offer.existing === null ? '' : t('passkey.place', { title: offer.existing.title, vault: offer.existing.vault });

  if (offer.excluded) {
    return (
      <Notice
        title="passkey.excluded.title"
        site={offer.rpId}
        button="passkey.ok"
        extra={<Elsewhere onLeave={onLeave} />}
        onClose={() => {
          onLeave('exists');
        }}
        onDismiss={() => {
          onLeave('cancelled');
        }}
      >
        <p className="m-0">{t('passkey.excluded.body', { place })}</p>
      </Notice>
    );
  }
  return (
    <Question
      {...props}
      title="passkey.create.title"
      submit={prompt.maybeSaved ? 'passkey.create.retry' : 'passkey.create.confirm'}
      ready={target !== undefined}
      answer={(pin) => browser.savePasskey(prompt.id, target?.id ?? '', pin)}
      explain={(code) => (code === 'not-found' || code === 'changed' ? t('passkey.create.changed') : null)}
    >
      <Account name={offer.account} browser={prompt.browser} />
      <p className="m-0 text-muted">{t('passkey.create.where')}</p>
      {targets.map(({ target: to, title, hint }) => (
        <Choice
          key={to.id}
          name="passkey"
          checked={target?.id === to.id}
          title={title}
          hint={hint}
          onChoose={() => {
            setTarget(to);
          }}
        />
      ))}
      {target?.shared === true && <Warning>{t('passkey.create.shared', { vault: target.vault })}</Warning>}
      {offer.existing !== null && <p className="m-0 text-muted">{t('passkey.create.existing', { place })}</p>}
      {prompt.maybeSaved && <Warning>{t('passkey.create.unclear')}</Warning>}
    </Question>
  );
}

/** What is left of a request that ended without the user: a passkey that the page does not know, perhaps one, or nothing (PA-9). */
function OrphanDialog({ prompt, onLeave, onChanged }: { prompt: PasskeyPrompt; onLeave: Leave; onChanged: () => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const close = () => {
    onLeave('cancelled');
    onChanged(); // the item is new in the list
  };
  if (prompt.itemId === '') {
    const what = prompt.maybeSaved ? 'unclear' : 'ended';
    return (
      <Notice title={`passkey.${what}.title`} site={prompt.rpId} button="passkey.ok" onClose={close}>
        <p className="m-0">{t(`passkey.${what}.body`)}</p>
      </Notice>
    );
  }
  return (
    <FormDialog
      guarded
      title={t('passkey.orphan.title')}
      description={prompt.rpId}
      submit={t('passkey.orphan.remove')}
      cancel={t('passkey.orphan.keep')}
      send={() => backend.removePasskey(prompt.itemId).then(close)}
      explain={(code) => t(`error.${code}`)}
      onClose={close}
    >
      <p className="m-0">{t('passkey.orphan.body')}</p>
    </FormDialog>
  );
}
