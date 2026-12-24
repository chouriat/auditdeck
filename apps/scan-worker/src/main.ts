import { setTimeout as pause } from 'node:timers/promises';

import { AddressResolver } from './addresses.js';
import { AuditDeckApi } from './api.js';
import { Docker } from './docker.js';
import { removeScanLeftovers } from './gate.js';
import { consoleLog as log, errorName } from './log.js';
import { runJob } from './run.js';
import { readSettings, SettingsError } from './settings.js';
import { SCAN_TOOLS } from './tools/index.js';

const CLAIM_EVERY_MS = 15_000;

async function main(): Promise<void> {
  const settings = readSettings(process.env);
  const shutdown = new AbortController();
  for (const signal of ['SIGTERM', 'SIGINT'] as const) {
    process.once(signal, () => shutdown.abort());
  }

  const docker = new Docker();
  const api = new AuditDeckApi(settings);
  const resolver = new AddressResolver({ sourceIp: settings.sourceIp });
  log('started');

  while (!shutdown.signal.aborted) {
    try {
      // Also right after a start: whatever a crash left behind is gone before the next job.
      const removed = await removeScanLeftovers(docker);
      if (removed > 0) {
        log('leftovers_removed', { containers: removed });
      }
      const job = await api.claim();
      if (job) {
        await runJob(job, {
          api,
          docker,
          resolver,
          tools: SCAN_TOOLS,
          sourceIp: settings.sourceIp,
          privateKey: settings.privateKey,
          network: 'bridge',
          log,
          shutdown: shutdown.signal,
        });
        continue;
      }
    } catch (err) {
      log('loop_failed', { error: errorName(err) });
    }
    await pause(CLAIM_EVERY_MS, undefined, { signal: shutdown.signal }).catch(() => undefined);
  }
  log('stopped');
}

main().catch((err: unknown) => {
  // Settings errors name the setting only, so their message is safe to print.
  log('start_failed', {
    error: err instanceof SettingsError ? err.message : errorName(err),
  });
  process.exitCode = 1;
});
