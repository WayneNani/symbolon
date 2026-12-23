import type { PolicySetting, ProposalChange } from '../backend/types';
import { useI18n } from '../i18n';
import { settingName, settingText } from '../lib/policy';

/** Settings of an org policy, one per row; a setting that changes shows its value before and after. */
export function SettingRows({ settings }: { settings: PolicySetting[] }) {
  const { t } = useI18n();
  return <Rows rows={settings.map((s) => [settingName(t, s), settingText(t, s)])} />;
}

function Rows({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="m-0 grid grid-cols-[minmax(0,max-content)_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
      {rows.map(([name, value]) => (
        <div key={name} className="contents">
          <dt className="text-muted">{name}</dt>
          <dd className="m-0 [overflow-wrap:anywhere]">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * What a proposal changes, beyond its one-line text (spec/03 QU-4, spec/13 QR-5): for a policy every setting with its
 * value before and after and then the settings that stay, for a member the whole account id.
 */
export function ChangeDetails({ change }: { change: ProposalChange | null }) {
  const { t } = useI18n();
  if (change === null || change.kind === 'other') {
    return <p className="m-0 text-[12.5px] text-bad">{t('admin.change.notShown')}</p>;
  }
  switch (change.kind) {
    case 'set-policy': {
      const same = change.settings.filter((s) => !s.changed);
      return (
        <>
          <SettingRows settings={change.settings.filter((s) => s.changed)} />
          <p className="m-0 text-[12.5px] text-muted">
            {t('admin.change.unchanged')}: {same.map((s) => `${settingName(t, s)}: ${settingText(t, s)}`).join('; ')}
          </p>
        </>
      );
    }
    case 'set-threshold':
      return null;
    case 'resolve-fork':
      return <Rows rows={[[t('admin.change.hash'), change.hash]]} />;
    case 'add-member':
      return (
        <>
          <Rows
            rows={[
              [t('admin.change.account'), change.accountId],
              [t('admin.change.key'), change.key],
            ]}
          />
          <p className={`m-0 text-[12.5px] ${change.keyState === 'pinned' ? 'text-muted' : 'text-bad'}`}>
            {t(`admin.change.key.${change.keyState}`)}
          </p>
        </>
      );
    case 'set-role':
    case 'remove-member':
      return <Rows rows={[[t('admin.change.account'), change.accountId]]} />;
  }
}
