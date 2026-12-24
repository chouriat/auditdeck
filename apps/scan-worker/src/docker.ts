import { execFile, spawn } from 'node:child_process';
import { createInterface } from 'node:readline';

/** A Docker command failed. The message leaves out the arguments, which can hold a URL. */
export class DockerError extends Error {
  public constructor(command: string, code: string | number | null) {
    super(`docker ${command} failed (${code ?? 'no exit code'})`);
    this.name = 'DockerError';
  }
}

export interface AttachedContainer {
  /** The exit code of the container. Rejects only when Docker itself cannot be started. */
  readonly exitCode: Promise<number>;
}

const MAX_LINE_LENGTH = 100_000;

/** Runs the `docker` program with an array of arguments. There is never a shell in between. */
export class Docker {
  public run(
    args: readonly string[],
    options: {
      readonly input?: string;
      readonly timeoutMs?: number;
      readonly maxBytes?: number;
    } = {},
  ): Promise<string> {
    return new Promise((resolve, reject) => {
      const child = execFile(
        'docker',
        [...args],
        {
          encoding: 'utf8',
          timeout: options.timeoutMs ?? 30_000,
          killSignal: 'SIGKILL',
          maxBuffer: options.maxBytes ?? 1_000_000,
          windowsHide: true,
        },
        (error, stdout) => {
          if (error) {
            reject(new DockerError(args[0] ?? '', error.code ?? error.signal ?? null));
          } else {
            resolve(stdout);
          }
        },
      );
      child.stdin?.on('error', () => undefined);
      child.stdin?.end(options.input ?? '');
    });
  }

  /**
   * Starts a created container and reads its error output line by line. The output goes to this
   * process only: containers run with `--log-driver none`, so Docker writes nothing to disk.
   */
  public startAttached(name: string, onLine: (line: string) => void): AttachedContainer {
    const child = spawn('docker', ['start', '--attach', name], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    for (const stream of [child.stdout, child.stderr]) {
      createInterface({ input: stream }).on('line', (line) => {
        if (line.length <= MAX_LINE_LENGTH) {
          onLine(line);
        }
      });
    }
    return {
      exitCode: new Promise((resolve, reject) => {
        child.once('error', () => reject(new DockerError('start', null)));
        child.once('close', (code) => resolve(code ?? -1));
      }),
    };
  }

  /** Ends a container at once. A container that already ended is fine. */
  public async kill(name: string): Promise<void> {
    await this.run(['kill', name]).catch(() => undefined);
  }
}
