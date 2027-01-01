import { useId, useState, type ReactNode } from 'react';
import type { CreatedLink, LinkMail } from '../backend/links-types';
import { errorCode } from '../backend/types';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label, Select } from '../components/ui/input';
import { useI18n, type MessageKey } from '../i18n';

/** Lifetimes the link dialogs offer, in hours (the backend allows 1 … 720). */
const LINK_HOURS = [1, 24, 168, 720] as const;

/** What both kinds of link have in common: the lifetime and what the receiver needs besides the link. */
export interface LinkTerms {
  expiresHours: number;
  password: string | null;
  email: string | null;
}

interface LinkFormProps {
  title: string;
  description: string;
  /** Label of the address field: the person who opens the link. */
  emailLabel: string;
  /** What else to say about the code. */
  emailNote?: string;
  disabled?: boolean;
  /** The number field beside the lifetime. */
  limit: ReactNode;
  create: (terms: LinkTerms) => Promise<CreatedLink>;
  onClose: () => void;
  /** The link was created and the user has read what to do with it. */
  onDone: () => void;
  children: ReactNode;
}

/**
 * The dialog that creates a link. The link goes to the clipboard in the backend; the UI never sees it. A link with an
 * address (spec/18 §10) ends with a page that stays until it is closed: the code goes to that mailbox, so the link
 * must not (MC-15). It stays open while the link is created, so that nobody misses that. Mounted only while it is open, so that no input outlives it.
 */
export function LinkForm({ title, description, emailLabel, emailNote = '', disabled = false, limit, create, onClose, onDone, children }: LinkFormProps) {
  const { t, date } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const hint = useId();
  const [hours, setHours] = useState(168);
  const [email, setEmail] = useState('');
  const [problem, setProblem] = useState<'mail-address' | 'no-mail' | null>(null);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<{ link: CreatedLink; email: string } | null>(null);
  const address = email.trim();
  const copied = (link: CreatedLink) => ({ date: date(link.expiresAt), seconds: link.clearsAfterSeconds });

  if (created !== null) {
    return (
      <Dialog open onOpenChange={onDone}>
        <DialogContent title={t('links.created.title')} description={t('links.created.until', copied(created.link))}>
          <div className="flex flex-col gap-3 overflow-y-auto px-[18px] py-3 text-sm">
            <ol id={hint} className="m-0 flex list-decimal flex-col gap-2 pl-5 break-words">
              <li>
                <strong>{t('links.created.channel', { email: created.email })}</strong>
              </li>
              <li>{t('links.created.code', { email: created.email })}</li>
            </ol>
            <div className="flex justify-end">
              <Button variant="primary" autoFocus aria-describedby={hint} onClick={onDone}>
                {t('links.created.done')}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    );
  }
  return (
    <Dialog
      open
      onOpenChange={() => {
        if (!busy) {
          onClose();
        }
      }}
    >
      <DialogContent title={title} description={description}>
        <form
          className="flex flex-col gap-3 overflow-y-auto px-[18px] py-3"
          onSubmit={(event) => {
            event.preventDefault();
            const password = (event.currentTarget.elements.namedItem('password') as HTMLInputElement).value;
            setBusy(true);
            create({ expiresHours: hours, password: password === '' ? null : password, email: address === '' ? null : address })
              .then(
                (link) => {
                  if (address !== '') {
                    setCreated({ link, email: address });
                    return;
                  }
                  notify(t('links.copied', copied(link)));
                  onDone();
                },
                (error: unknown) => {
                  const code = errorCode(error);
                  if (code === 'mail-address' || code === 'no-mail') {
                    setProblem(code);
                    return;
                  }
                  fail(error);
                },
              )
              .finally(() => {
                setBusy(false);
              });
          }}
        >
          {children}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Label className="flex flex-col gap-1">
              {t('links.expiresIn')}
              <Select
                value={hours}
                onChange={(event) => {
                  setHours(Number(event.target.value));
                }}
              >
                {LINK_HOURS.map((h) => (
                  <option key={h} value={h}>
                    {t(`links.hours.${String(h)}` as MessageKey)}
                  </option>
                ))}
              </Select>
            </Label>
            {limit}
          </div>
          <fieldset className="m-0 flex flex-col gap-3 rounded-[10px] border border-line px-3 pt-1 pb-3">
            <legend className="px-1 text-xs font-medium">{t('links.protect')}</legend>
            <Label className="flex flex-col gap-1">
              {emailLabel}
              <Input
                value={email}
                inputMode="email"
                autoComplete="off"
                spellCheck={false}
                aria-invalid={problem !== null}
                aria-describedby={hint}
                onChange={(event) => {
                  setEmail(event.target.value);
                  setProblem(null);
                }}
              />
            </Label>
            <div id={hint} className="text-xs empty:hidden">
              {problem !== null && (
                <p role="alert" className="m-0 text-bad">
                  {t(`error.${problem}`)}
                </p>
              )}
              {problem === null && address !== '' && (
                <p className="m-0 text-warn">
                  {t('links.email.code')} <strong>{t('links.email.channel')}</strong> {emailNote}
                </p>
              )}
            </div>
            <Label className="flex flex-col gap-1">
              {t('links.password')}
              <Input name="password" type="password" autoComplete="off" />
            </Label>
          </fieldset>
          <div className="flex justify-end gap-2">
            <DialogClose asChild>
              <Button disabled={busy}>{t('links.cancel')}</Button>
            </DialogClose>
            <Button type="submit" variant="primary" disabled={busy || disabled}>
              {t('links.create')}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** The line of a link with an address in the lists; the address itself is stored nowhere readable (spec/18 MC-9). */
export function LinkMailLine({ link }: { link: LinkMail }) {
  const { tp } = useI18n();
  return link.email && <div>{tp('links.email.sent', link.codesSent, { failed: link.codeFailures })}</div>;
}
