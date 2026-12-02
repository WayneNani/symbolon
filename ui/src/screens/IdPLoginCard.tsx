import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import type { IdPBackend, IdPOrgView } from '../backend/idp-types';
import { errorCode } from '../backend/types';
import { ErrorState } from '../components/common';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** The IdP card of the settings, shown where the backend has the IdP login and an org requires one (spec/24 IP-8a). */
export function IdPLoginSection() {
  const idp = useBackend().idp;
  if (idp === undefined) {
    return null;
  }
  return <IdPLoginCard idp={idp} />;
}

/**
 * The orgs whose policy requires a login at their IdP, with the state of this device's login and the login in the
 * system browser (spec/24 IP-5…IP-8). Without a valid login the org's vaults stay closed (IP-17).
 */
export function IdPLoginCard({ idp }: { idp: IdPBackend }) {
  const { t, date } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const load = useCallback(() => idp.listIdPOrgs(), [idp]);
  const { state, reload } = useAsync(load);
  const [waiting, setWaiting] = useState<string | null>(null);

  if (state.status === 'loading' || (state.status === 'ok' && state.data.length === 0)) {
    return null;
  }

  const login = (org: IdPOrgView) => {
    setWaiting(org.orgId);
    idp
      .idpLogin(org.orgId)
      .then(
        (result) => {
          const notes = [t('idp.done', { name: org.name, date: date(result.validUntil) })];
          if (!result.enforced) {
            notes.push(t('idp.notEnforced'));
          }
          if (result.subjectChanged) {
            notes.push(t('idp.subjectChanged'));
          }
          notify(notes.join(' '));
          reload();
        },
        (error: unknown) => {
          if (errorCode(error) === 'cancelled') {
            notify(t('idp.cancelled'));
            return;
          }
          fail(error);
        },
      )
      .finally(() => {
        setWaiting(null);
      });
  };

  return (
    <section aria-labelledby="idp-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3">
      <h3 id="idp-heading" className="m-0 text-sm font-semibold">
        {t('idp.title')}
      </h3>
      <p className="m-0 text-xs text-muted">{t('idp.hint')}</p>
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {state.data.map((org) => (
            <li key={org.orgId} className="flex flex-col gap-1 text-sm">
              <div className="flex items-center gap-2">
                <span className="min-w-0 flex-1 font-medium break-words">{org.name}</span>
                <Badge tone={org.valid ? 'neutral' : 'warn'}>{org.valid ? t('idp.valid') : t('idp.needed')}</Badge>
              </div>
              <span className="text-xs break-all text-muted">{org.issuer}</span>
              {org.valid && org.validUntil !== null && (
                <span className="text-xs text-muted">{t('idp.until', { date: date(org.validUntil) })}</span>
              )}
              {waiting === org.orgId ? (
                <div className="flex items-center gap-2">
                  <p role="status" className="m-0 flex-1 text-xs">
                    {t('idp.waiting')}
                  </p>
                  <Button
                    size="sm"
                    onClick={() => {
                      idp.cancelIdPLogin().catch(fail);
                    }}
                  >
                    {t('idp.cancel')}
                  </Button>
                </div>
              ) : (
                <div>
                  <Button
                    size="sm"
                    disabled={waiting !== null}
                    onClick={() => {
                      login(org);
                    }}
                  >
                    {t('idp.login')}
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
