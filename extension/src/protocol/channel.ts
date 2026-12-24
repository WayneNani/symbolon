/** A message channel to the app: what the background sends through the native-messaging port and receives back. */
import type { FromApp, ToApp } from './wire';

export interface Channel {
  send(m: ToApp): void;
  /** The next message of the app; rejects when the port closed or the message is outside the schema. */
  receive(): Promise<FromApp>;
  close(): void;
  /** The port closed, or a message was outside the schema. */
  readonly closed: boolean;
}

/** The app answered with an outer error (locked, unpaired, busy, rate, denied, invalid, no-app). */
export class AppError extends Error {
  constructor(readonly code: string) {
    super(`app: ${code}`);
    this.name = 'AppError';
  }
}

/** Receives the next message and turns an outer error into an AppError. */
export async function expect<T extends FromApp['t']>(ch: Channel, t: T): Promise<Extract<FromApp, { t: T }>> {
  const m = await ch.receive();
  if (m.t === 'error') {
    throw new AppError(m.code);
  }
  if (m.t !== t) {
    throw new AppError('invalid');
  }
  return m as Extract<FromApp, { t: T }>;
}
