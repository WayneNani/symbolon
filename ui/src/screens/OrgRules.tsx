import { useId, useState } from 'react';
import type { AdminBackend, OrgAdminView, OrgPolicyView, PolicySetting } from '../backend/types';
import { FormDialog } from '../components/formdialog';
import { SettingRows } from '../components/orgchange';
import { Button } from '../components/ui/button';
import { Input, Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { settingName, settingOptions, settingValue } from '../lib/policy';
import { useOutcome } from './OrgMembers';

/** How many signatures a change needs, and the policy (spec/13 PO-2, AV-4). */
export function Rules({ policy, manage, onRules, onThreshold }: { policy: OrgPolicyView; manage: boolean; onRules: () => void; onThreshold: () => void }) {
  const { t } = useI18n();
  const adminAccess = policy.settings.some((s) => s.key === 'admin_access' && s.new === 'true');
  return (
    <>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <p className="m-0 min-w-0 flex-1 basis-56">{t('admin.quorum', { threshold: policy.threshold, admins: policy.admins })}</p>
        {manage && policy.admins > 1 && (
          <Button size="sm" onClick={onThreshold}>
            {t('family.threshold')}
          </Button>
        )}
      </div>
      {adminAccess && <p className="m-0 mb-2 rounded-md bg-warn-soft px-2 py-1 text-warn">{t('admin.adminAccess')}</p>}
      {!policy.supported && (
        <p role="alert" className="m-0 mb-2 rounded-md bg-bad-soft px-2 py-1 text-bad">
          {t('admin.unsupported', { keys: policy.unknownKeys.join(', ') })}
        </p>
      )}
      <details>
        <summary className="cursor-pointer text-muted">{t('family.rules.show')}</summary>
        <div className="pt-2">
          <SettingRows settings={policy.settings} />
        </div>
      </details>
      {manage && policy.supported && (
        <div className="pt-2">
          <Button size="sm" onClick={onRules}>
            {t('family.rules.edit')}
          </Button>
        </div>
      )}
    </>
  );
}

/** How many owners and admins have to sign an important change (spec/03 OL-2). */
export function ThresholdDialog({ admin, view, onClose, onDone }: { admin: AdminBackend; view: OrgAdminView; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const outcome = useOutcome();
  const { threshold, admins } = view.policy;
  const [value, setValue] = useState(threshold);
  return (
    <FormDialog
      title={t('family.threshold')}
      description={`${t('family.threshold.body')} ${t('family.threshold.now', { count: threshold })}`}
      submit={t('family.sign')}
      ready={value !== threshold}
      send={() =>
        admin.setThreshold(view.org.id, value).then((r) => {
          outcome(r, t('family.threshold.done', { count: value }));
          onDone();
        })
      }
      onClose={onClose}
    >
      <Select
        aria-label={t('family.threshold.label')}
        value={value}
        onChange={(event) => {
          setValue(Number(event.target.value));
        }}
      >
        {Array.from({ length: admins }, (_, i) => i + 1).map((n) => (
          <option key={n} value={n}>
            {t('family.threshold.option', { count: n, admins })}
          </option>
        ))}
      </Select>
      {value === 1 && admins > 1 && <p className="m-0 text-warn">{t('family.threshold.single')}</p>}
      {value === admins && admins > 1 && <p className="m-0 text-warn">{t('family.threshold.every')}</p>}
    </FormDialog>
  );
}

const IDP = ['idp.issuer', 'idp.client_id', 'idp.max_age', 'idp.group'] as const;
const HALF_A_DAY = '43200';
const isIdP = (key: string) => key.startsWith('idp.');

/** The value of a setting in its field; the backend shows a text that is empty in quotes. */
const fieldText = (s: PolicySetting): string => (s.new === '""' ? '' : (s.new ?? ''));

/**
 * Changes the policy in two steps: the form, then every setting that changes with its value before and after. The backend
 * signs exactly what the second step shows (spec/13 QR-3, QR-5).
 */
export function RulesDialog({ admin, view, onClose, onDone }: { admin: AdminBackend; view: OrgAdminView; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const outcome = useOutcome();
  const { settings } = view.policy;
  const [edits, setEdits] = useState<Record<string, string>>({});
  const [shown, setShown] = useState<PolicySetting[] | null>(null);
  const valueOf = (s: PolicySetting) => edits[s.key] ?? fieldText(s);
  const changed = settings.filter((s) => valueOf(s) !== fieldText(s));
  // The policy key idp is one text for its four settings (devicelayer.ParsePolicyValue).
  const login = (): string => {
    const [issuer, client, age, group] = IDP.map((key) => settings.filter((s) => s.key === key).map(valueOf).join('').trim());
    return issuer === '' ? 'none' : [issuer, client, age === '' ? HALF_A_DAY : age, group].join(',');
  };
  const fields = (shows: (s: PolicySetting) => boolean) =>
    settings.filter(shows).map((s) => (
      <Setting
        key={s.key}
        setting={s}
        value={valueOf(s)}
        onChange={(value) => {
          setEdits({ ...edits, [s.key]: value });
        }}
      />
    ));

  if (shown !== null) {
    return (
      <FormDialog
        key="sign"
        title={t('family.rules.change')}
        description={t('family.rules.change.body')}
        submit={t('family.sign')}
        send={() =>
          admin.proposePolicy(view.org.id).then((r) => {
            outcome(r, t('family.rules.done'));
            onDone();
          })
        }
        onClose={onClose}
      >
        <SettingRows settings={shown.filter((s) => s.changed)} />
        {shown.some((s) => s.key === 'admin_access' && s.changed && s.new === 'true') && <p className="m-0 text-warn">{t('admin.adminAccess')}</p>}
        <div>
          <Button
            onClick={() => {
              setShown(null);
            }}
          >
            {t('family.back')}
          </Button>
        </div>
      </FormDialog>
    );
  }
  return (
    <FormDialog
      key="edit"
      title={t('family.rules.edit')}
      description={t('family.rules.body')}
      submit={t('family.rules.next')}
      ready={changed.length > 0}
      send={() => {
        const changes = Object.fromEntries(changed.filter((s) => !isIdP(s.key)).map((s) => [s.key, valueOf(s)]));
        if (changed.some((s) => isIdP(s.key))) {
          changes['idp'] = login();
        }
        return admin.previewPolicy(view.org.id, changes).then(setShown);
      }}
      explain={(code) => (code === 'invalid' ? t('family.rules.invalid') : null)}
      onClose={onClose}
    >
      {/* Nobody sets "optional" and "min_client" by hand: they say what newer versions of the app write. */}
      {fields((s) => s.known && s.key !== 'optional' && s.key !== 'min_client' && !isIdP(s.key))}
      <details>
        <summary className="cursor-pointer text-muted">{t('family.rules.idp')}</summary>
        <div className="flex flex-col gap-3 pt-2">
          <p className="m-0 text-xs text-muted">{t('family.rules.idp.hint')}</p>
          {fields((s) => isIdP(s.key))}
        </div>
      </details>
    </FormDialog>
  );
}

function Setting({ setting, value, onChange }: { setting: PolicySetting; value: string; onChange: (value: string) => void }) {
  const { t } = useI18n();
  const id = useId();
  const options = settingOptions(setting.key);
  const change = (event: { target: { value: string } }) => {
    onChange(event.target.value);
  };
  return (
    <div className="grid grid-cols-2 items-center gap-3">
      <Label htmlFor={id}>{settingName(t, setting)}</Label>
      {options.length === 0 ? (
        <Input id={id} type={isIdP(setting.key) && setting.key !== 'idp.max_age' ? 'text' : 'number'} autoComplete="off" spellCheck={false} value={value} onChange={change} />
      ) : (
        <Select id={id} value={value} onChange={change}>
          {options.map((o) => (
            <option key={o} value={o}>
              {settingValue(t, setting.key, o)}
            </option>
          ))}
        </Select>
      )}
    </div>
  );
}
