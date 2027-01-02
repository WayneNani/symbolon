import { useCallback, useState } from "react";
import { useAppInfo, useBackend } from "../backend/context";
import { errorCode, type BackendErrorCode } from "../backend/types";
import { LoadingState, Working } from "../components/common";
import { useConfirm } from "../components/confirm";
import { Icon } from "../components/icons";
import { Button } from "../components/ui/button";
import { useI18n } from "../i18n";
import { useRestart } from "../lib/restart";
import { useAsync } from "../lib/useAsync";
import { AccountSwitch } from "./AccountSwitch";
import { KeyCeremony } from "./KeyCeremony";
import { PasskeyUnlockHint } from "./PasskeyDialog";
import { TpmUnlock } from "./TpmPin";

/**
 * Shown while locked. Unlocking happens in the backend with the platform method or an enrolled security key; the UI
 * never sees a key. A device whose key store copy is gone (spec/07 KS-11, KS-14) offers only its security keys. A
 * device set up with keys whose account is not at the server yet says so (spec/05 §1.1 step 6): the key unlock
 * completes it; after a refusal the setup can be discarded (CancelSetup), and the setup shows again. A device whose
 * client state is gone (07 CS-23) says so and starts a new one only after a question. An installation with the account of
 * somebody in need (spec/12 EA-24) lets the user choose which one to unlock. A device whose key the TPM keeps
 * (byPin, 07 KS-25) asks for its PIN instead of the platform method.
 */
export function LockScreen({
  byPin,
  refused: syncRefused,
  onUnlocked,
}: {
  byPin: boolean;
  /** Why the app locked again right after the last unlock. */
  refused: BackendErrorCode | null;
  onUnlocked: () => void;
}) {
  const { t } = useI18n();
  const backend = useBackend();
  const key = backend.securityKey;
  const tpm = byPin ? backend.tpm : undefined;
  const { unlockMethod } = useAppInfo();
  const [busy, setBusy] = useState(false);
  const [failed, setFailure] = useState<BackendErrorCode | null>(null);
  const failure = failed ?? syncRefused;
  const [refusedNow, setRefusedNow] = useState(false);
  const [stateMissing, setStateMissing] = useState(false);
  const [newState, setNewState] = useState(false);
  const { ask, dialog } = useConfirm();
  const restart = useRestart();
  const load = useCallback(
    () => (key === undefined ? Promise.resolve(null) : key.getSecurityKey()),
    [key],
  );
  const { state } = useAsync(load);
  const status = state.status === "ok" ? state.data : null;
  const enrolled = key !== undefined && status?.enrolled === true;
  const keysOnly = enrolled && !status.keyStoreCopy;
  // The system prompt waits for the key status only where it could be gone; a failed status keeps it.
  const system =
    key === undefined ||
    state.status === "error" ||
    (status !== null && !keysOnly);
  // Until the key status is known neither action shows; say so instead of an empty card.
  const loading = key !== undefined && state.status === "loading";
  const refused = enrolled && (status.setupRefused || refusedNow);
  const pending = enrolled && status.setupPending && !refused;
  const account = backend.account;

  const unlockWithKey = (pin: string) =>
    key === undefined
      ? Promise.resolve()
      : key.unlockWithSecurityKey(pin).catch((error: unknown) => {
          if (errorCode(error) === "setup-refused") {
            setRefusedNow(true);
          }
          if (errorCode(error) === "state-missing") {
            setStateMissing(true);
          }
          throw error;
        });
  /** The user gives up the missing client state (07 CS-23); the unlock then takes over what the server serves. */
  const startAnew = (setup: NonNullable<typeof account>) => {
    ask({
      title: t("lock.newState.title"),
      body: t("lock.newState.body"),
      confirm: t("lock.newState.confirm"),
      onConfirm: () => {
        setup.startNewState().then(
          () => {
            setStateMissing(false);
            setFailure(null);
            setNewState(true);
          },
          (error: unknown) => {
            setFailure(errorCode(error));
          },
        );
      },
    });
  };
  const discard = (setup: NonNullable<typeof account>) => {
    ask({
      title: t("lock.setup.discard.title"),
      body: t("lock.setup.discard.body"),
      confirm: t("lock.setup.discard.confirm"),
      onConfirm: () => {
        void setup.cancelSetup().finally(() => {
          restart?.();
        });
      },
    });
  };

  const unlock = () => {
    setBusy(true);
    setFailure(null);
    backend.unlock().then(onUnlocked, (error: unknown) => {
      setBusy(false);
      setFailure(errorCode(error));
      setStateMissing(errorCode(error) === "state-missing");
    });
  };

  return (
    <main className="grid flex-1 place-items-center bg-bg p-4">
      <section
        aria-labelledby="lock-title"
        aria-busy={loading}
        className="flex w-full max-w-sm flex-col items-center gap-3 rounded-2xl border border-line bg-panel px-6 py-8 text-center shadow-xl"
      >
        <span className="grid size-14 place-items-center rounded-2xl bg-accent-soft text-accent">
          <Icon name="lock" className="size-7" />
        </span>
        <h1 id="lock-title" className="m-0 text-xl font-semibold">
          {t("lock.title")}
        </h1>
        <p className="m-0 text-sm text-muted">{t("lock.hint")}</p>
        <PasskeyUnlockHint />
        <AccountSwitch />
        {loading && <LoadingState />}
        {system && tpm !== undefined && (
          <TpmUnlock
            tpm={tpm}
            onUnlocked={onUnlocked}
            onFailure={(code) => {
              setStateMissing(code === "state-missing");
            }}
          />
        )}
        {system && tpm === undefined && busy && <Working text={t("lock.unlocking")} className="mt-2" />}
        {system && tpm === undefined && !busy && (
          <>
            {/* autoFocus: the main action on this screen */}
            <Button
              variant="primary"
              className="mt-2 w-full py-2.5"
              autoFocus
              onClick={unlock}
            >
              {t(`lock.unlock.${unlockMethod}`)}
            </Button>
            {failure !== null && (
              <p role="alert" className="m-0 text-sm text-bad">
                {t(`error.${failure}`)}
              </p>
            )}
          </>
        )}
        {pending && (
          <p className="m-0 text-sm text-warn">{t("lock.setup.pending")}</p>
        )}
        {refused && (
          <p className="m-0 text-sm text-warn">{t("lock.setup.refused")}</p>
        )}
        {key !== undefined && enrolled && !busy && (
          // KS-10: any enrolled key unlocks; without the system prompt it is the main action.
          <KeyCeremony
            label={t("lock.unlock.security-key")}
            action={unlockWithKey}
            onDone={onUnlocked}
            working="lock.unlocking"
            autoFocus={keysOnly}
            primary={keysOnly}
          />
        )}
        {newState && (
          <p role="status" className="m-0 text-sm text-warn">
            {t("lock.newState.ready")}
          </p>
        )}
        {stateMissing && account !== undefined && (
          <Button
            variant="danger"
            className="w-full"
            onClick={() => {
              startAnew(account);
            }}
          >
            {t("lock.newState")}
          </Button>
        )}
        {refused && account !== undefined && (
          <Button
            variant="danger"
            className="w-full"
            onClick={() => {
              discard(account);
            }}
          >
            {t("lock.setup.discard")}
          </Button>
        )}
        {dialog}
      </section>
    </main>
  );
}
