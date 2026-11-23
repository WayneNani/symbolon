import { useState } from 'react';

/** The time of the first render (milliseconds), for relative labels like "vor 2 Tagen". Stable across re-renders. */
export function useNow(): number {
  const [now] = useState(Date.now);
  return now;
}
