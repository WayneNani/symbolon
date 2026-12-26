import { useState, type SubmitEvent } from 'react';
import type { SettingsBackend } from '../backend/settings-types';
import { errorCode } from '../backend/types';
import { useConfirm } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';

/**
 * Adds a new device to the account (05 §3, PR-10, PR-11): the button opens the pairing window at the server, the user
 * types the code the new device shows, sees which device asks and adds exactly that one.
 */
export function AddDevice({ settings, onAdded }: { settings: SettingsBackend; onAdded: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const failure = useFailure();
  const { ask, dialog } = useConfirm();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState('');

  const fail = (error: unknown) => {
    const kind = errorCode(error);
    if (kind === 'invalid' || kind === 'not-found' || kind === 'integrity') {
      notify(t(`settings.addDevice.${kind}`));
      return;
    }
    failure(error);
  };
  /** One call at a time: a second one with the same code would discard the request (PR-5). */
  const run = (call: Promise<void>) => {
    setBusy(true);
    void call.catch(fail).finally(() => {
      setBusy(false);
    });
  };

  const check = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    run(
      settings.receivePairing(code).then((r) => {
        setCode(''); // it works once
        ask({
          title: t('settings.addDevice.title', { name: r.name }),
          body: t('settings.addDevice.body', { storage: r.storage === 'hardware' ? 'Hardware' : 'Software' }),
          confirm: t('settings.addDevice.confirm'),
          onConfirm: () => {
            run(
              settings.approvePairing(r.authorityId).then(() => {
                setOpen(false);
                notify(t('settings.addDevice.done', { name: r.name }));
                onAdded();
              }),
            );
          },
          onCancel: () => {
            run(settings.declinePairing());
          },
        });
      }),
    );
  };

  if (!open) {
    return (
      <Button
        size="sm"
        className="self-start"
        disabled={busy}
        onClick={() => {
          run(
            settings.expectPairing().then(() => {
              setOpen(true);
            }),
          );
        }}
      >
        {t('settings.addDevice')}
      </Button>
    );
  }
  return (
    <form className="flex flex-col gap-2" onSubmit={check}>
      <p className="m-0 text-xs text-muted">{t('settings.addDevice.hint')}</p>
      <Label className="flex flex-col gap-1">
        {t('settings.addDevice.code')}
        <Input
          autoFocus
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          value={code}
          onChange={(event) => {
            setCode(event.target.value);
          }}
        />
      </Label>
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={busy || code.trim() === ''}>
          {t('settings.addDevice.check')}
        </Button>
        <Button
          size="sm"
          onClick={() => {
            setCode('');
            setOpen(false);
          }}
        >
          {t('confirm.cancel')}
        </Button>
      </div>
      {dialog}
    </form>
  );
}
