import { useCallback, useId, useState } from 'react';
import { useBackend } from '../backend/context';
import type { ContactCheck, ContactView, ContactsBackend } from '../backend/contacts-types';
import { errorCode } from '../backend/types';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** The "Kontakte" view of the sidebar, shown where the backend has contacts (spec/13 AV-7a). */
export function ContactsSection() {
  const contacts = useBackend().contacts;
  if (contacts === undefined) {
    return null;
  }
  return <ContactsView contacts={contacts} />;
}

/** The pinned accounts with their pin state and the check of their safety numbers (02 PN-1, OI-8). */
export function ContactsView({ contacts }: { contacts: ContactsBackend }) {
  const { t, date } = useI18n();
  const load = useCallback(() => contacts.listContacts(), [contacts]);
  const { state, reload } = useAsync(load);
  const [checking, setChecking] = useState<ContactView | null>(null);

  return (
    <section aria-labelledby="contacts-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="contacts-heading" className="m-0 text-xl font-semibold">
          {t('contacts.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('contacts.hint')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.length === 0 && <EmptyState icon="users" title={t('contacts.empty')} body="" />}
      {state.status === 'ok' && state.data.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {state.data.map((contact) => (
            <li key={contact.accountId} className="flex items-center gap-3 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <b>{contact.name}</b>
                  <Badge tone={contact.pin === 'verified' ? 'neutral' : 'warn'}>{t(`contacts.pin.${contact.pin}`)}</Badge>
                </div>
                {contact.verified !== null && (
                  <div className="text-xs text-muted">{t('contacts.verifiedAt', { date: date(contact.verified) })}</div>
                )}
              </div>
              <Button
                onClick={() => {
                  setChecking(contact);
                }}
              >
                {contact.pin === 'verified' ? t('contacts.show') : t('contacts.check')}
              </Button>
            </li>
          ))}
        </ul>
      )}
      <VerifyContactDialog
        contacts={contacts}
        contact={checking}
        onClose={() => {
          setChecking(null);
        }}
        onVerified={reload}
      />
    </section>
  );
}

/**
 * Shows the safety number of a contact and checks the number the contact reads out (02 PN-1). Used by the contacts
 * view and the members list of the admin view.
 */
export function VerifyContactDialog({
  contacts,
  contact,
  onClose,
  onVerified,
}: {
  contacts: ContactsBackend;
  /** null closes the dialog. */
  contact: ContactView | null;
  onClose: () => void;
  onVerified: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const inputId = useId();
  const [typed, setTyped] = useState('');
  const [mismatch, setMismatch] = useState(false);

  const close = () => {
    setTyped('');
    setMismatch(false);
    onClose();
  };

  return (
    <Dialog
      open={contact !== null}
      onOpenChange={(open) => {
        if (!open) {
          close();
        }
      }}
    >
      {contact !== null && (
        <DialogContent title={t('contacts.verify.title', { name: contact.name })} description={t('contacts.verify.body', { name: contact.name })}>
          <div className="flex flex-col gap-3 px-[18px] py-4 text-sm">
            <div>
              <div className="text-xs text-muted">{t('contacts.verify.number')}</div>
              <p
                className="m-0 grid grid-cols-4 gap-x-3 gap-y-1 font-mono text-base tracking-wider"
                aria-label={t('contacts.verify.number')}
              >
                {contact.safetyNumber.split(' ').map((group, i) => (
                  <span key={i}>{group}</span>
                ))}
              </p>
            </div>
            {contact.pin === 'verified' ? (
              <p className="m-0 text-muted">{t('contacts.verify.done')}</p>
            ) : (
              <form
                noValidate
                className="flex flex-col gap-2"
                onSubmit={(event) => {
                  event.preventDefault();
                  contacts.verifyContact(contact.accountId, typed).then(
                    () => {
                      notify(t('contacts.verified', { name: contact.name }));
                      close();
                      onVerified();
                    },
                    (error: unknown) => {
                      if (errorCode(error) === 'invalid') {
                        setMismatch(true);
                        return;
                      }
                      fail(error);
                    },
                  );
                }}
              >
                <Label htmlFor={inputId}>{t('contacts.verify.typed', { name: contact.name })}</Label>
                <Input
                  id={inputId}
                  inputMode="numeric"
                  autoComplete="off"
                  spellCheck={false}
                  value={typed}
                  onChange={(event) => {
                    setTyped(event.target.value);
                    setMismatch(false);
                  }}
                />
                {mismatch && (
                  <p role="alert" className="m-0 text-bad">
                    {t('contacts.verify.mismatch', { name: contact.name })}
                  </p>
                )}
                <div className="flex justify-end gap-2">
                  <DialogClose asChild>
                    <Button>{t('confirm.cancel')}</Button>
                  </DialogClose>
                  <Button type="submit" variant="primary" disabled={typed.trim() === ''}>
                    {t('contacts.verify.submit')}
                  </Button>
                </div>
              </form>
            )}
            {contact.pin === 'verified' && (
              <div className="flex justify-end">
                <DialogClose asChild>
                  <Button>{t('contacts.verify.close')}</Button>
                </DialogClose>
              </div>
            )}
            <ServerCheck
              contacts={contacts}
              contact={contact}
              onChanged={() => {
                close();
                onVerified();
              }}
            />
          </div>
        </DialogContent>
      )}
    </Dialog>
  );
}

/** The safety number as 12 groups of 5 digits in a grid. */
function NumberGrid({ number, label }: { number: string; label: string }) {
  return (
    <p className="m-0 grid grid-cols-4 gap-x-3 gap-y-1 font-mono text-base tracking-wider" aria-label={label}>
      {number.split(' ').map((group, i) => (
        <span key={i}>{group}</span>
      ))}
    </p>
  );
}

/**
 * Compares what the server shows for a contact with the pin (spec/13 AV-7b): a changed key is re-pinned only with
 * the new number the contact reads out (02 PN-3); a fork of the contact's log moves the pin only to the resolution
 * that was shown, after the user asked the contact (03 FR-12).
 */
function ServerCheck({ contacts, contact, onChanged }: { contacts: ContactsBackend; contact: ContactView; onChanged: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const inputId = useId();
  const [check, setCheck] = useState<ContactCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [typed, setTyped] = useState('');
  const [mismatch, setMismatch] = useState(false);
  const name = contact.name;
  const resolution = check?.fork?.resolution ?? null;

  const run = () => {
    setBusy(true);
    contacts.checkContact(contact.accountId).then(
      (c) => {
        setBusy(false);
        setCheck(c);
      },
      (error: unknown) => {
        setBusy(false);
        fail(error);
      },
    );
  };

  return (
    <div className="flex flex-col gap-2 border-t border-line pt-3">
      {check === null && (
        <div className="flex items-center justify-between gap-2">
          <span className="text-muted">{t('contacts.server.hint')}</span>
          <Button onClick={run} disabled={busy}>
            {t('contacts.server.check')}
          </Button>
        </div>
      )}
      {check?.status === 'current' && (
        <p role="status" className="m-0 text-muted">
          {t('contacts.server.current', { name })}
        </p>
      )}
      {check?.fork != null && (
        <div role="alert" className="flex flex-col gap-2">
          <p className="m-0 text-bad">{t('contacts.fork.body', { name, seq: String(check.fork.seq) })}</p>
          {resolution === null ? (
            <p className="m-0">{t('contacts.fork.unresolved', { name })}</p>
          ) : (
            <>
              <p className="m-0">
                {t('contacts.fork.resolved', { name, seq: String(resolution.seq), hash: resolution.hash.slice(0, 16) })}
              </p>
              <div className="flex justify-end">
                <Button
                  variant="primary"
                  onClick={() => {
                    contacts.acceptContactResolution(contact.accountId, resolution.hash).then(
                      () => {
                        notify(t('contacts.fork.accepted', { name }));
                        onChanged();
                      },
                      (error: unknown) => {
                        setCheck(null);
                        fail(error);
                      },
                    );
                  }}
                >
                  {t('contacts.fork.accept')}
                </Button>
              </div>
            </>
          )}
        </div>
      )}
      {check?.servedSafetyNumber != null && (
        <form
          noValidate
          className="flex flex-col gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            contacts.acceptKeyChange(contact.accountId, typed).then(
              () => {
                notify(t('contacts.key.accepted', { name }));
                onChanged();
              },
              (error: unknown) => {
                if (errorCode(error) === 'invalid') {
                  setMismatch(true);
                  return;
                }
                fail(error);
              },
            );
          }}
        >
          <p role="alert" className="m-0 text-bad">
            {t(check.status === 'key-changed' ? 'contacts.key.changed' : 'contacts.key.uncomparable', { name })}
          </p>
          <div className="text-xs text-muted">{t('contacts.key.number')}</div>
          <NumberGrid number={check.servedSafetyNumber} label={t('contacts.key.number')} />
          <Label htmlFor={inputId}>{t('contacts.verify.typed', { name })}</Label>
          <Input
            id={inputId}
            inputMode="numeric"
            autoComplete="off"
            spellCheck={false}
            value={typed}
            onChange={(event) => {
              setTyped(event.target.value);
              setMismatch(false);
            }}
          />
          {mismatch && <p className="m-0 text-bad">{t('contacts.verify.mismatch', { name })}</p>}
          <div className="flex justify-end">
            <Button type="submit" variant="primary" disabled={typed.trim() === ''}>
              {t('contacts.key.accept')}
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}
