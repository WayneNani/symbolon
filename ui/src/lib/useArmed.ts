import { useEffect, useState } from 'react';

/** The button that allows something stays disabled this long after its dialog opened. */
export const ARM_MS = 1000;

/** Whether the dialog has been open for ARM_MS, so that a keystroke meant elsewhere never allows. */
export function useArmed(): boolean {
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => {
      setArmed(true);
    }, ARM_MS);
    return () => {
      clearTimeout(timer);
    };
  }, []);
  return armed;
}
