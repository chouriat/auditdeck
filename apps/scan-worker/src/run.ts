import {
  planScan,
  SCAN_END_REASON_META,
  SCAN_LIMITS,
  SCAN_TIME_BLOCKERS,
  type ScanJob,
  type ScanPlan,
  type ScanResultRequestInput,
  type ScanRunKind,
} from '@auditdeck/core';

import { AddressRefusedError, type AddressResolver } from './addresses.js';
import { ApiStatusError, type AuditDeckApi } from './api.js';
import { type AttachedContainer, type Docker } from './docker.js';
import { Gate, removeScanLeftovers } from './gate.js';
import { errorName, type Log } from './log.js';
import {
  checkSignIn,
  openSignedInHeader,
  redactHeaderValue,
  type SignedInHeader,
} from './signed-in.js';
import { isSiteHealthy } from './site-check.js';
import { approvedOrigins, requireAddress, type ScanTool, type ToolContext } from './tools/tool.js';

import type { KeyObject } from 'node:crypto';

export type EndReason = ScanResultRequestInput['reason'];

/** `lost` ends the scan without a report: AuditDeck gives up on the run by itself. */
type StopReason = EndReason | 'lost';

export interface RunTiming {
  readonly heartbeatMs: number;
  readonly giveUpMs: number;
  readonly siteCheckMs: number;
  readonly siteCheckFailures: number;
  readonly signInCheckMs: number;
}

export const DEFAULT_TIMING: RunTiming = {
  heartbeatMs: SCAN_LIMITS.heartbeatIntervalMs,
  giveUpMs: SCAN_LIMITS.workerGivesUpAfterMs,
  siteCheckMs: 30_000,
  siteCheckFailures: 3,
  signInCheckMs: 60_000,
};

export interface RunDependencies {
  readonly api: Pick<AuditDeckApi, 'heartbeat' | 'result'>;
  readonly docker: Docker;
  readonly resolver: AddressResolver;
  readonly tools: Partial<Readonly<Record<ScanRunKind, ScanTool>>>;
  readonly sourceIp: string;
  /** Opens the header of a test account (FR-126). */
  readonly privateKey?: KeyObject | null;
  /** Docker network of the gate. */
  readonly network: string;
  readonly log: Log;
  readonly timing?: Partial<RunTiming>;
  /** Ends the current run when the program is asked to stop. */
  readonly shutdown?: AbortSignal;
}

class Stopped extends Error {
  public constructor(public readonly reason: StopReason) {
    super(reason);
    this.name = 'Stopped';
  }
}

/** The first reason to stop wins. */
class StopSwitch {
  private current: StopReason | null = null;
  private resolveStopped: (reason: StopReason) => void = () => undefined;
  public readonly stopped = new Promise<StopReason>((resolve) => {
    this.resolveStopped = resolve;
  });

  public stop(reason: StopReason): void {
    if (this.current === null) {
      this.current = reason;
      this.resolveStopped(reason);
    }
  }

  public check(): void {
    if (this.current !== null) {
      throw new Stopped(this.current);
    }
  }

  /** Waits for the work, but not longer than until somebody stops the run. */
  public async race<T>(work: Promise<T>): Promise<T> {
    work.catch(() => undefined);
    const outcome = await Promise.race([
      work.then((value) => ({ value })),
      this.stopped.then((reason) => ({ reason })),
    ]);
    if ('reason' in outcome) {
      throw new Stopped(outcome.reason);
    }
    return outcome.value;
  }
}

/** The same decision as the web app, made again from the terms in the job (safety rule 2). */
export function planFromJob(job: ScanJob, sourceIp: string, now: Date): ScanPlan {
  return planScan(
    {
      access: null,
      // AuditDeck hands out a job only for signed terms on an audit in progress.
      signedTermsRequired: true,
      termsSigned: true,
      auditStatus: 'IN_PROGRESS',
      automatedScanning: job.terms.automatedScanning,
      scope: job.terms.scope,
      sourceIps: job.terms.sourceIps,
      scanSourceIp: sourceIp,
      target: job.terms.target,
      kind: job.kind,
      signedIn: job.signedIn !== null,
      startedAt: new Date(job.startedAt),
    },
    now,
  );
}

/** Null when the job may go on. */
export function reasonToStop(job: ScanJob, sourceIp: string, now: Date): EndReason | null {
  const plan = planFromJob(job, sourceIp, now);
  if (!plan.ready) {
    return SCAN_TIME_BLOCKERS.includes(plan.blocker) ? 'window_closed' : 'terms_changed';
  }
  if (
    JSON.stringify(plan.hosts) !== JSON.stringify(job.plan.hosts) ||
    plan.requestsPerSecond !== job.plan.requestsPerSecond
  ) {
    return 'terms_changed';
  }
  return now.getTime() >= runDeadline(job, plan).getTime() ? plan.deadlineReason : null;
}

function runDeadline(job: ScanJob, plan: Extract<ScanPlan, { ready: true }>): Date {
  return new Date(Math.min(plan.deadline.getTime(), Date.parse(job.plan.deadline)));
}

const pause = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Runs one job from the second check to the clean-up. Never throws for a problem of the job. */
export async function runJob(job: ScanJob, deps: RunDependencies): Promise<void> {
  const timing = { ...DEFAULT_TIMING, ...deps.timing };
  const log: Log = (event, values) => deps.log(event, { runId: job.runId, ...values });
  const stop = new StopSwitch();
  const timers: NodeJS.Timeout[] = [];
  let requestCount: number | undefined;
  let gate: Gate | null = null;
  let resolvedAddresses: Record<string, string[]> = {};
  let toolVersions: Readonly<Record<string, string>> = {};

  // ---- heartbeats: from now on, silence from AuditDeck ends the run
  let lastGoodHeartbeat = Date.now();
  let beating = false;
  const beat = async () => {
    if (beating) {
      return;
    }
    beating = true;
    try {
      const answer = await deps.api.heartbeat(
        job,
        requestCount === undefined ? {} : { requestCount },
      );
      lastGoodHeartbeat = Date.now();
      if (answer.action === 'stop') {
        stop.stop(isWorkerReason(answer.reason) ? answer.reason : 'lost');
      } else {
        await gate?.keepOpen();
      }
    } catch (err) {
      log('heartbeat_failed', { error: errorName(err) });
      if (err instanceof ApiStatusError && err.status === 404) {
        stop.stop('lost');
      }
    } finally {
      beating = false;
    }
  };
  timers.push(
    setInterval(() => void beat(), timing.heartbeatMs),
    setInterval(
      () => {
        if (Date.now() - lastGoodHeartbeat >= timing.giveUpMs) {
          stop.stop('lost');
        }
        const reason = reasonToStop(job, deps.sourceIp, new Date());
        if (reason) {
          stop.stop(reason);
        }
      },
      Math.min(1000, timing.heartbeatMs),
    ),
  );
  const onShutdown = () => stop.stop('scanner_error');
  deps.shutdown?.addEventListener('abort', onShutdown);

  let reason: StopReason;
  let output: string | null = null;
  let context: ToolContext | null = null;
  let started: AttachedContainer | null = null;
  let toolEnded = false;
  const tool = deps.tools[job.kind];
  try {
    const early = reasonToStop(job, deps.sourceIp, new Date());
    if (early) {
      throw new Stopped(early);
    }
    if (!tool) {
      throw new Stopped('scanner_error');
    }
    toolVersions = tool.versions;
    if (deps.shutdown?.aborted) {
      onShutdown();
    }

    const addresses = await stop.race(
      deps.resolver.resolve(job.plan.hosts.map((host) => host.host)),
    );
    resolvedAddresses = Object.fromEntries([...addresses].map(([host, ip]) => [host, [ip]]));
    const signedIn = openSignedInHeader(job, deps.privateKey);
    const toolContext: ToolContext = {
      job,
      addresses,
      signedIn,
      now: new Date(),
      deadline: new Date(job.plan.deadline),
    };
    context = toolContext;

    const sites = siteChecks(context);
    for (const site of sites) {
      if (!(await stop.race(isSiteHealthy(site)))) {
        throw new Stopped('target_unhealthy');
      }
    }

    if (signedIn && (await stop.race(signInState(toolContext, signedIn))) !== 'signed_in') {
      throw new Stopped('signed_out');
    }

    gate = await Gate.open(deps.docker, {
      runId: job.runId,
      routes: tool.routes(context),
      network: deps.network,
    });
    for (const [name, content] of Object.entries(tool.files?.(context) ?? {})) {
      await gate.writeFile(name, content);
    }
    stop.check();
    let reachedLimit = false;
    const container = await gate.startTool(tool.container(context), (line) => {
      const count = tool.readRequestCount?.(line) ?? null;
      requestCount = count === null ? requestCount : Math.max(requestCount ?? 0, count);
      reachedLimit ||= tool.reachedLimit?.(line, toolContext) ?? false;
    });
    log('scan_started', { kind: job.kind, hosts: job.plan.hosts.length });
    started = container;
    void watchSites(sites, timing, stop);
    if (signedIn) {
      void watchSignIn(toolContext, signedIn, timing, stop);
    }

    const exitCode = await stop.race(container.exitCode);
    log('tool_ended', { exitCode });
    toolEnded = true;
    const succeeded = tool.successExitCodes.includes(exitCode);
    reason = succeeded ? (reachedLimit ? 'time_limit' : 'finished') : 'scanner_error';
  } catch (err) {
    if (err instanceof Stopped) {
      reason = err.reason;
    } else if (err instanceof AddressRefusedError) {
      reason = 'address_refused';
    } else {
      log('run_failed', { error: errorName(err) });
      reason = 'scanner_error';
    }
  }

  // ---- first end the traffic, then look at the results
  const keepsResults = reason !== 'lost' && SCAN_END_REASON_META[reason].keepsResults;
  try {
    if (keepsResults && gate && started && !toolEnded && tool?.reportMs) {
      await letToolReport(gate, started, tool.reportMs, log);
    }
    await gate?.killTool();
    timers.forEach((timer) => clearInterval(timer));
    deps.shutdown?.removeEventListener('abort', onShutdown);
    stop.stop('scanner_error'); // ends the site checks

    if (reason !== 'lost' && keepsResults && gate && tool && context) {
      ({ output, reason } = await collectOutput(gate, tool, context, reason, log, toolEnded));
    }
  } finally {
    await removeScanLeftovers(deps.docker).catch((err: unknown) => {
      log('clean_up_failed', { error: errorName(err) });
    });
  }

  if (reason === 'lost') {
    log('run_dropped');
    return;
  }
  await sendResult(
    job,
    {
      reason,
      toolVersions: { ...toolVersions },
      resolvedAddresses,
      ...(requestCount === undefined ? {} : { requestCount }),
      output,
    },
    deps.api,
    log,
  );
}

function isWorkerReason(reason: string): reason is EndReason {
  return reason !== 'worker_lost' && reason !== 'not_started_in_time';
}

function siteChecks(context: ToolContext) {
  const { job } = context;
  return job.plan.hosts.map((host) => ({
    url: `${approvedOrigins([host])[0]!}/`,
    address: requireAddress(context, host.host),
    runId: job.runId,
  }));
}

/** One GET per host every 30 seconds. Three failures in a row of one host end the scan. */
async function watchSites(
  sites: ReturnType<typeof siteChecks>,
  timing: RunTiming,
  stop: StopSwitch,
): Promise<void> {
  const failures = new Map<string, number>();
  try {
    for (;;) {
      await stop.race(pause(timing.siteCheckMs));
      for (const site of sites) {
        const healthy = await stop.race(isSiteHealthy(site));
        const count = healthy ? 0 : (failures.get(site.url) ?? 0) + 1;
        failures.set(site.url, count);
        if (count >= timing.siteCheckFailures) {
          stop.stop('target_unhealthy');
        }
        await stop.race(pause(Math.min(1000, timing.siteCheckMs)));
      }
    }
  } catch {
    // The run ended.
  }
}

async function signInState(context: ToolContext, header: SignedInHeader) {
  const { job } = context;
  const address = requireAddress(context, new URL(header.origin).hostname);
  return checkSignIn({ job, header, address });
}

/** Three answers in a row that say nothing count as signed out: a check that fails stops the scan. */
async function watchSignIn(
  context: ToolContext,
  header: SignedInHeader,
  timing: RunTiming,
  stop: StopSwitch,
): Promise<void> {
  let unknown = 0;
  try {
    for (;;) {
      await stop.race(pause(timing.signInCheckMs));
      const state = await stop.race(signInState(context, header));
      unknown = state === 'unknown' ? unknown + 1 : 0;
      if (state === 'signed_out' || unknown >= 3) {
        stop.stop('signed_out');
      }
    }
  } catch {
    // The run ended.
  }
}

/** Cuts the traffic first. Then the scanner ends its open steps and writes down what it found. */
async function letToolReport(
  gate: Gate,
  container: AttachedContainer,
  reportMs: number,
  log: Log,
): Promise<void> {
  try {
    await gate.cutTraffic();
  } catch (err) {
    log('cut_failed', { error: errorName(err) });
    return; // The caller ends the scanner at once.
  }
  await Promise.race([container.exitCode.catch(() => undefined), pause(reportMs)]);
}

async function collectOutput(
  gate: Gate,
  tool: ScanTool,
  context: ToolContext,
  reason: EndReason,
  log: Log,
  ended: boolean,
): Promise<{ readonly output: string | null; readonly reason: EndReason }> {
  let raw: string | null;
  try {
    raw = await gate.readFile(tool.outputFile, SCAN_LIMITS.maxResultBytes);
  } catch (err) {
    log('output_unreadable', { error: errorName(err) });
    return { output: null, reason: ended ? 'scanner_error' : reason };
  }
  if (raw === null) {
    if (tool.outputOptional) {
      return { output: '', reason };
    }
    return { output: null, reason: ended ? 'scanner_error' : reason };
  }
  if (Buffer.byteLength(raw) >= SCAN_LIMITS.maxResultBytes) {
    return { output: null, reason: 'result_too_large' };
  }
  let output: string;
  try {
    const cleaned = tool.cleanOutput?.(raw, context) ?? raw;
    output = context.signedIn ? redactHeaderValue(cleaned, context.signedIn.value) : cleaned;
  } catch (err) {
    // Never upload what could not be cleaned.
    log('output_not_cleaned', { error: errorName(err) });
    return { output: null, reason: 'scanner_error' };
  }
  return output.length > SCAN_LIMITS.maxOutputLength
    ? { output: null, reason: 'result_too_large' }
    : { output, reason };
}

/** Tries for less than the 90 seconds after which AuditDeck gives up on the run. */
async function sendResult(
  job: ScanJob,
  input: ScanResultRequestInput,
  api: RunDependencies['api'],
  log: Log,
): Promise<void> {
  const giveUpAt = Date.now() + SCAN_LIMITS.workerGivesUpAfterMs;
  for (;;) {
    try {
      await api.result(job, input);
      log('run_reported', { reason: input.reason, requests: input.requestCount ?? null });
      return;
    } catch (err) {
      const refused = err instanceof ApiStatusError && err.status < 500;
      log('report_failed', { error: errorName(err), status: refused ? err.status : null });
      if (refused || Date.now() >= giveUpAt) {
        return;
      }
      await pause(5000);
    }
  }
}
