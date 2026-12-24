import { useEffect, useState } from 'react';

const STEP_MS = 30_000;

/** The current time (milliseconds), brought up to date every `step`: half a minute does for labels like "vor 2 Tagen". */
export function useNow(step = STEP_MS): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => {
      setNow(Date.now());
    }, step);
    return () => {
      clearInterval(timer);
    };
  }, [step]);
  return now;
}
