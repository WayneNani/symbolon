import { useCallback, useContext } from 'react';
import { useBackend } from '../backend/context';
import type { BrokenChain } from '../backend/types';
import { Button } from '../components/ui/button';
import { Dialog, DialogContent } from '../components/ui/dialog';
import { useI18n } from '../i18n';
import { useArmed } from '../lib/useArmed';
import { QuestionEnded, useQuestion } from '../lib/useQuestion';

/**
 * Shows the question about a vault with damaged changes whenever a running operation asks it (spec/04 HD-12). The
 * operation waits for the answer; the backend closes the question itself when the app is locked.
 */
export function BrokenChainMount() {
  const backend = useBackend();
  const load = useCallback(() => backend.getBrokenChain(), [backend]);
  const subscribe = useCallback((changed: () => void) => backend.onBrokenChain(changed), [backend]);
  const { question, ended, done } = useQuestion(load, subscribe);

  if (question === null) {
    return null;
  }
  const answer = (confirmed: boolean) => {
    done(question.id);
    // "not-found": the question was closed in the meantime, which counts as a no.
    backend.answerBrokenChain(question.id, confirmed).catch(() => undefined);
  };
  return (
    <QuestionEnded value={ended}>
      <BrokenChainDialog key={question.id} question={question} onAnswer={answer} />
    </QuestionEnded>
  );
}

/**
 * The question itself: what is damaged, which change would be named and what a yes means. "Nicht bestätigen" comes first
 * and has the focus; Escape and a click outside are a no. The other button is armed after a moment.
 */
export function BrokenChainDialog({ question: q, onAnswer }: { question: BrokenChain; onAnswer: (confirmed: boolean) => void }) {
  const { t } = useI18n();
  const armed = useArmed();
  const ended = useContext(QuestionEnded);

  return (
    <Dialog
      open
      onOpenChange={() => {
        onAnswer(false);
      }}
    >
      <DialogContent
        title={t('broken.title', { vault: q.vault })}
        description={t(`broken.reason.${q.reason}`)}
        className="w-[min(560px,calc(100vw-32px))]"
      >
        <div className="flex flex-col gap-2 overflow-y-auto px-[18px] py-3 text-sm">
          <p className="m-0">{t('broken.end', { change: q.change })}</p>
          <p className="m-0 font-mono text-xs break-all text-muted">{q.hash}</p>
          <p className="m-0 font-semibold">{t('broken.final')}</p>
          <ul className="m-0 flex list-disc flex-col gap-1 pl-5">
            <li>{t('broken.stops')}</li>
            <li>{t('broken.others')}</li>
          </ul>
          <p className="m-0">{t('broken.otherwise')}</p>
        </div>
        <div className="flex justify-end gap-2 px-[18px] py-3">
          <Button
            onClick={() => {
              onAnswer(false);
            }}
          >
            {t(ended ? 'question.close' : 'broken.no')}
          </Button>
          <Button
            variant="danger"
            disabled={!armed}
            onClick={() => {
              onAnswer(true);
            }}
          >
            {t('broken.yes')}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
