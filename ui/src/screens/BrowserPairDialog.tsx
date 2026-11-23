import { useEffect, useId, useState } from 'react';
import type { BrowserBackend, BrowserPairingRequest } from '../backend/browser-types';
import { useBackend } from '../backend/context';
import { Button } from '../components/ui/button';
import { Dialog, DialogContent } from '../components/ui/dialog';
import { Input, Label } from '../components/ui/input';
import { useI18n, type MessageKey } from '../i18n';
import { ARM_MS } from './SshConfirmDialog';

/** Mounts the pairing dialog where the backend has the extension channel (MainView: only while unlocked). */
export function BrowserPairMount() {
  const browser = useBackend().browser;
  if (browser === undefined) {
    return null;
  }
  return <BrowserPairHost browser={browser} />;
}

type Shown = { kind: 'request'; request: BrowserPairingRequest } | { kind: 'paired'; code: string } | null;

/**
 * Shows the pairing dialog whenever the backend reports one (spec/14 BX-11) and, after the right code, the second
 * code for the extension (BX-12). That one stays until the user closes it, although the backend's dialog is over.
 */
export function BrowserPairHost({ browser }: { browser: BrowserBackend }) {
  const [shown, setShown] = useState<Shown>(null);

  useEffect(() => {
    let active = true;
    const refresh = () => {
      browser.getPairing().then(
        (request) => {
          if (active) {
            setShown((current) => (current?.kind === 'paired' ? current : request === null ? null : { kind: 'request', request }));
          }
        },
        () => undefined,
      );
    };
    refresh();
    const off = browser.onPairing(refresh);
    return () => {
      active = false;
      off();
    };
  }, [browser]);

  if (shown === null) {
    return null;
  }
  if (shown.kind === 'paired') {
    return (
      <PairedDialog
        code={shown.code}
        onClose={() => {
          setShown(null);
        }}
      />
    );
  }
  const request = shown.request;
  return (
    <BrowserPairDialog
      key={request.id}
      request={request}
      onAnswer={(code) => browser.answerPairing(request.id, code)}
      onPaired={(code) => {
        setShown({ kind: 'paired', code });
      }}
      onDeny={() => {
        setShown(null);
        // A dialog that ended in the meantime is "not-found": the backend denied it already.
        browser.denyPairing(request.id).catch(() => undefined);
      }}
    />
  );
}

interface DialogProps {
  request: BrowserPairingRequest;
  onAnswer: (code: string) => Promise<{ paired: boolean; code: string; triesLeft: number }>;
  onPaired: (code: string) => void;
  onDeny: () => void;
}

/**
 * The question: which browser and extension ask, and the code the extension shows, typed by the user (never shown
 * here). The code field has the focus, "Ablehnen" comes before "Koppeln"; "Koppeln" is enabled one second after the
 * dialog appears and only with eight digits, so no stray keystroke pairs; Escape and a click outside deny.
 */
export function BrowserPairDialog({ request, onAnswer, onPaired, onDeny }: DialogProps) {
  const { t, tp } = useI18n();
  const codeId = useId();
  const hintId = useId();
  const [armed, setArmed] = useState(false);
  const [now, setNow] = useState(Date.now);
  const [code, setCode] = useState('');
  const [triesLeft, setTriesLeft] = useState(request.triesLeft);
  const [wrong, setWrong] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const arm = setTimeout(() => {
      setArmed(true);
    }, ARM_MS);
    const tick = setInterval(() => {
      setNow(Date.now());
    }, 1000);
    return () => {
      clearTimeout(arm);
      clearInterval(tick);
    };
  }, []);

  const digits = code.replace(/\D/g, '');
  const seconds = Math.max(0, Math.ceil((Date.parse(request.expiresAt) - now) / 1000));
  const kind = request.browser === 'chromium' || request.browser === 'firefox' ? t(`browser.kind.${request.browser}` as MessageKey) : request.browser;
  const submit = () => {
    setBusy(true);
    onAnswer(digits).then(
      (answer) => {
        setBusy(false);
        if (answer.paired) {
          onPaired(answer.code);
          return;
        }
        setTriesLeft(answer.triesLeft);
        setWrong(true);
        setCode('');
      },
      () => {
        setBusy(false);
        onDeny();
      },
    );
  };

  return (
    <Dialog open onOpenChange={onDeny}>
      <DialogContent title={t('browser.pair.title')} description={t('browser.pair.body')} className="w-[min(520px,calc(100vw-32px))]">
        <dl className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 px-[18px] py-3 text-sm">
          <dt className="text-muted">{t('browser.pair.browser')}</dt>
          <dd className="m-0">{kind}</dd>
          <dt className="text-muted">{t('browser.pair.extension')}</dt>
          <dd className="m-0 font-mono text-xs break-all">{request.caller}</dd>
          <dt className="text-muted">{t('browser.pair.program')}</dt>
          <dd className="m-0 font-mono text-xs break-all">{request.program === '' ? t('browser.pair.unknownProgram') : request.program}</dd>
        </dl>
        <form
          className="flex flex-col gap-1.5 px-[18px]"
          onSubmit={(event) => {
            event.preventDefault();
            submit();
          }}
        >
          <Label htmlFor={codeId}>{t('browser.pair.code')}</Label>
          <Input
            id={codeId}
            value={code}
            inputMode="numeric"
            autoComplete="off"
            spellCheck={false}
            maxLength={9}
            aria-describedby={hintId}
            className="font-mono tracking-widest"
            onChange={(event) => {
              setCode(event.target.value);
            }}
          />
          <p id={hintId} className="m-0 text-xs text-muted">
            {t('browser.pair.code.hint')}
          </p>
          {wrong && (
            <p role="alert" className="m-0 text-[13px] text-bad">
              {tp('browser.pair.wrong', triesLeft)}
            </p>
          )}
          <p className="m-0 text-xs text-muted" aria-live="off">
            {t('browser.pair.remaining', { seconds })}
          </p>
          <div className="flex justify-end gap-2 py-3">
            <Button type="button" onClick={onDeny}>
              {t('browser.pair.deny')}
            </Button>
            <Button type="submit" variant="primary" disabled={!armed || busy || digits.length !== 8}>
              {t('browser.pair.confirm')}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** The second code, for the user to type into the extension (BX-12). */
function PairedDialog({ code, onClose }: { code: string; onClose: () => void }) {
  const { t } = useI18n();
  return (
    <Dialog open onOpenChange={onClose}>
      <DialogContent title={t('browser.pair.done.title')} description={t('browser.pair.done.body')} className="w-[min(440px,calc(100vw-32px))]">
        <p className="m-0 px-[18px] py-3 text-center font-mono text-3xl tracking-widest" data-testid="app-code">
          {code.slice(0, 3)} {code.slice(3)}
        </p>
        <div className="flex justify-end gap-2 px-[18px] py-3">
          <Button variant="primary" onClick={onClose}>
            {t('browser.pair.done.close')}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
