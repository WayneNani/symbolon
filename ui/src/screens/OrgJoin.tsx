import { useState } from 'react';
import type { ContactView } from '../backend/contacts-types';
import type { OrgJoined } from '../backend/family-types';
import type { AdminBackend, OrgSummary } from '../backend/types';
import { FormDialog, TextField } from '../components/formdialog';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { useI18n } from '../i18n';

/** Founds an org (spec/05 OL-1). */
export function CreateOrgDialog({ admin, onClose, onCreated }: { admin: AdminBackend; onClose: () => void; onCreated: (orgId: string) => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const [name, setName] = useState('');
  return (
    <FormDialog
      title={t('family.create')}
      description={t('family.create.body')}
      submit={t('family.create.submit')}
      ready={name.trim() !== ''}
      send={() =>
        admin.createOrg(name.trim()).then((orgId) => {
          notify(t('family.created', { org: name.trim() }));
          onCreated(orgId);
        })
      }
      explain={(code) => (code === 'name-taken' ? t('family.name.taken') : null)}
      onClose={onClose}
    >
      <TextField label={t('family.name')} value={name} onChange={setName} />
    </FormDialog>
  );
}

/** Redeems an invitation (spec/05 IN-3); the caller shows the safety number of the owner next. */
export function JoinOrgDialog({ admin, onClose, onJoined }: { admin: AdminBackend; onClose: () => void; onJoined: (joined: OrgJoined) => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const [code, setCode] = useState('');
  const [name, setName] = useState('');
  return (
    <FormDialog
      title={t('family.join')}
      description={t('family.join.body')}
      submit={t('family.join.submit')}
      ready={code.trim() !== '' && name.trim() !== ''}
      send={() =>
        admin.joinOrg(code.trim(), name.trim()).then((joined) => {
          notify(t('family.joined', { org: joined.name }));
          onJoined(joined);
        })
      }
      explain={(problem) => {
        switch (problem) {
          case 'name-taken':
            return t('family.name.taken');
          case 'invalid':
          case 'not-found':
            return t('family.join.invalid');
          default:
            return null;
        }
      }}
      onClose={onClose}
    >
      <TextField label={t('family.join.code')} value={code} onChange={setCode} mono />
      <TextField label={t('family.join.name')} value={name} onChange={setName} />
    </FormDialog>
  );
}

/** The new invitation: it is shown once, since only the invited person should have it. */
export function InvitationDialog({ admin, code, onClose }: { admin: AdminBackend; code: string; onClose: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  return (
    <Dialog open onOpenChange={onClose}>
      <DialogContent title={t('family.invite.title')} description={t('family.invite.body')} className="w-[min(480px,calc(100vw-32px))]">
        <div className="flex flex-col gap-3 px-[18px] py-4 text-sm">
          <code aria-label={t('family.invite.code')} className="rounded-lg border border-line bg-page px-3 py-2 break-all select-all">
            {code}
          </code>
          <div>
            {t('family.invite.next')}
            <ol className="m-0 mt-1 pl-5">
              <li>{t('family.invite.step1')}</li>
              <li>{t('family.invite.step2')}</li>
              <li>{t('family.invite.step3')}</li>
            </ol>
          </div>
          <div className="flex justify-end gap-2">
            <DialogClose asChild>
              <Button>{t('family.done')}</Button>
            </DialogClose>
            <Button
              variant="primary"
              onClick={() => {
                admin.copyInvitation(code).then((r) => {
                  notify(t('family.invite.copied', { seconds: r.clearsAfterSeconds }));
                }, fail);
              }}
            >
              {t('family.invite.copy')}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Admits an applicant (spec/02 PN-1, 05 IN-4): the number that this person reads out has to match before the entry is
 * signed. It is not shown, so that nobody copies it from the screen. A contact that was compared before needs no number.
 */
export function AdmitDialog({ admin, org, contact, onClose, onAdmitted }: {
  admin: AdminBackend;
  org: OrgSummary;
  contact: ContactView;
  onClose: () => void;
  onAdmitted: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const known = contact.pin === 'verified';
  // A contact without a name is shown by the start of its account id; one that has a name keeps it.
  const unnamed = contact.accountId.startsWith(contact.name);
  const [name, setName] = useState(unnamed ? '' : contact.name);
  const [number, setNumber] = useState('');
  return (
    <FormDialog
      title={t('family.admit.title', { name: contact.name })}
      description={known ? t('family.admit.known', { name: contact.name }) : t('family.admit.body')}
      submit={known ? t('family.admit.submit') : t('family.admit.compare')}
      cancel={t('family.later')}
      ready={(known || number.trim() !== '') && name.trim() !== ''}
      send={() =>
        admin.admit(org.id, contact.accountId, name.trim(), known ? '' : number).then(() => {
          notify(t('family.admitted', { name: name.trim(), org: org.name }));
          onAdmitted();
        })
      }
      explain={(code) => {
        switch (code) {
          case 'invalid':
            return t('family.admit.mismatch');
          case 'name-taken':
            return t('error.name-taken');
          default:
            return null;
        }
      }}
      onClose={onClose}
    >
      {!known && <TextField label={t('family.admit.number')} value={number} onChange={setNumber} mono />}
      {unnamed && <TextField label={t('family.admit.name')} value={name} onChange={setName} />}
    </FormDialog>
  );
}
