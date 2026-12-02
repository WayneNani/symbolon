import { useCallback, useId, useState } from 'react';
import { useBackend } from '../backend/context';
import type { ContactView, ContactsBackend } from '../backend/contacts-types';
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
          </div>
        </DialogContent>
      )}
    </Dialog>
  );
}
