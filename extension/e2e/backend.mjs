// The Go side of a browser test: a Go test binary that talks one JSON object per line over stdin and stdout.
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';

export function env(name) {
  const v = process.env[name];
  if (v === undefined || v === '') {
    throw new Error(`${name} is not set`);
  }
  return v;
}

export class Backend {
  /** Runs the test `name` of the binary; onMessage may take a message (true) before next sees it. */
  constructor(binary, name, vars, onMessage = () => false) {
    this.messages = [];
    this.waiters = [];
    this.ended = null;
    this.proc = spawn(binary, ['-test.run', `^${name}$`, '-test.count', '1'], {
      env: { ...process.env, ...vars },
      stdio: ['pipe', 'pipe', 'inherit'],
    });
    this.exited = new Promise((resolve) => this.proc.on('exit', resolve));
    void this.exited.then((code) => {
      this.ended = new Error(`${name} exited (${code})`);
      this.flush();
    });
    createInterface({ input: this.proc.stdout }).on('line', (line) => {
      if (!line.startsWith('{')) {
        process.stderr.write(`${name}: ${line}\n`); // go test's own output (PASS, a failure)
        return;
      }
      const message = JSON.parse(line);
      if (!onMessage(message)) {
        this.messages.push(message);
        this.flush();
      }
    });
  }

  flush() {
    for (const w of [...this.waiters]) {
      const i = this.messages.findIndex(w.match);
      if (i >= 0) {
        this.waiters.splice(this.waiters.indexOf(w), 1);
        w.resolve(this.messages.splice(i, 1)[0]);
      }
    }
    if (this.ended !== null) {
      for (const w of this.waiters.splice(0)) {
        w.reject(this.ended);
      }
    }
  }

  /** The next message that matches (taken from the queue). */
  next(match) {
    return new Promise((resolve, reject) => {
      this.waiters.push({ match, resolve, reject });
      this.flush();
    });
  }

  send(message) {
    this.proc.stdin.write(`${JSON.stringify(message)}\n`);
  }

  async stop() {
    this.proc.stdin.end();
    return this.exited;
  }
}
