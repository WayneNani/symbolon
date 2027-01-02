/**
 * The hosts on which the user switched passkeys on (spec/14 BX-43). The browser keeps the list as the extension's host permissions;
 * the scripts follow it.
 */
export interface Script {
  id: string;
  matches: string[];
  js: string[];
  runAt: 'document_start';
  world: 'MAIN' | 'ISOLATED';
}

export interface HostApi {
  /** The match patterns of the extension's host permissions. */
  hosts(): Promise<string[]>;
  registered(): Promise<unknown[]>;
  register(s: Script[]): Promise<void>;
  update(s: Script[]): Promise<void>;
  unregister(): Promise<void>;
  /** Open tabs of the hosts. */
  tabs(matches: string[]): Promise<number[]>;
  /** Runs a script in frame 0 of an open tab. */
  run(tabId: number, s: Script): Promise<void>;
}

const pattern = (host: string) => `https://${host}/*`;

/** What the popup asks the browser for: exactly this host. */
export function permission(host: string): { origins: string[] } {
  return { origins: [pattern(host)] };
}

/**
 * The patterns for exactly one host. Only these switch passkeys on, so that switching a host off works also when the user allowed
 * the extension on all pages in the browser's settings.
 */
const single = (patterns: string[]) => patterns.filter((p) => /^https:\/\/[^*/]+\/\*$/.test(p));

function scripts(matches: string[]): Script[] {
  return [
    { id: 'passkey-relay', matches, js: ['passkey-relay.js'], runAt: 'document_start', world: 'ISOLATED' },
    { id: 'passkey-page', matches, js: ['passkey-page.js'], runAt: 'document_start', world: 'MAIN' },
  ];
}

export class Hosts {
  private last: Promise<void> = Promise.resolve();

  constructor(private readonly api: HostApi) {}

  /** Whether the user switched the host on. */
  async on(host: string): Promise<boolean> {
    return (await this.api.hosts()).includes(pattern(host));
  }

  /** Brings the scripts in line with the granted hosts, one change after the other. */
  sync(): Promise<void> {
    const next = this.last.then(async () => {
      const matches = single(await this.api.hosts());
      const have = (await this.api.registered()).length > 0;
      if (matches.length === 0) {
        await (have ? this.api.unregister() : undefined);
      } else {
        await (have ? this.api.update(scripts(matches)) : this.api.register(scripts(matches)));
      }
    });
    this.last = next.catch(() => undefined);
    return next;
  }

  /** The user switched hosts on: their open pages get the scripts at once. */
  async added(patterns: string[]): Promise<void> {
    await this.sync();
    const matches = single(patterns);
    if (matches.length === 0) {
      return; // no url means every tab
    }
    for (const tab of await this.api.tabs(matches)) {
      for (const s of scripts(matches)) {
        await this.api.run(tab, s).catch(() => undefined); // a page of the browser itself, or gone meanwhile
      }
    }
  }
}
