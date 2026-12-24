import {
  SCAN_LIMITS,
  type ScanEndReason,
  type ScanRunKind,
  type ScanRunStatus,
} from '@auditdeck/core';

import { ConflictError, NotFoundError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  requireAuditInOrg,
  requireId,
  requireMemberUserInOrg,
  requireOrgId,
  requireTargetInOrg,
  toInputJson,
} from './_guards.js';
import { createEvidenceTx, type CreateEvidenceRepoInput } from './evidence.js';
import { createFindingTx, type CreateFindingRepoInput } from './findings.js';

/** Serializes "is another scan active?" checks across every organization. */
export const SCAN_ADVISORY_LOCK_KEY = 1_121_001;

const SCAN_RUN_INCLUDE = {
  target: { select: { id: true, name: true, type: true, environment: true } },
  startedBy: { select: { id: true, name: true } },
  stopRequestedBy: { select: { id: true, name: true } },
} as const;

/** Ordinary reads never load the sealed header. Only `takeSealedHeader` does. */
const SCAN_RUN_OMIT = { sealedHeader: true } as const;

export interface CreateScanRunRepoInput {
  readonly targetId: string;
  readonly kind: ScanRunKind;
  readonly startedById: string;
  /** Host names of `plan`, compared with every active run. */
  readonly hosts: readonly string[];
  readonly plan: unknown;
  /** Encrypts the header of a test account for the run with this id. */
  readonly sealHeader?: (scanRunId: string) => unknown;
}

export interface EndScanRunRepoInput {
  readonly status: Exclude<ScanRunStatus, 'QUEUED' | 'RUNNING'>;
  readonly endReason: ScanEndReason;
  readonly partial?: boolean;
  readonly now: Date;
  readonly requestCount?: number | undefined;
  readonly toolVersions?: Readonly<Record<string, string>> | undefined;
  readonly resolvedAddresses?: Readonly<Record<string, readonly string[]>> | undefined;
  /** The run was claimed but found blocked before anything was sent. */
  readonly neverStarted?: boolean;
  /** With a lease hash, only the scan server holding that lease can end the run. */
  readonly leaseHash?: string;
}

export interface ExistingFindingKey {
  readonly code: string;
  readonly title: string;
  readonly scannerFingerprint: string | null;
}

export interface ScanResultsRepoInput<TPlan> {
  readonly evidence: CreateEvidenceRepoInput;
  readonly toolsUsed: readonly string[];
  /** Runs inside the transaction, with the audit locked, so duplicates are found reliably. */
  readonly planFindings: (existing: readonly ExistingFindingKey[]) => {
    readonly plan: TPlan;
    readonly findings: readonly CreateFindingRepoInput[];
  };
  readonly resultCounts: (plan: TPlan, createdCount: number) => unknown;
}

function planHosts(plan: Prisma.JsonValue): readonly string[] {
  const hosts = (plan as { hosts?: unknown } | null)?.hosts;
  return Array.isArray(hosts)
    ? hosts.map((entry) => String((entry as { host?: unknown } | null)?.host ?? ''))
    : [];
}

function endData(input: EndScanRunRepoInput) {
  return {
    status: input.status,
    endReason: input.endReason,
    partial: input.partial === true,
    endedAt: input.now,
    leaseHash: null,
    sealedHeader: Prisma.DbNull,
    ...(input.neverStarted ? { startedAt: null, heartbeatAt: null } : {}),
    ...(input.requestCount !== undefined ? { requestCount: input.requestCount } : {}),
    ...(input.toolVersions !== undefined ? { toolVersions: toInputJson(input.toolVersions) } : {}),
    ...(input.resolvedAddresses !== undefined
      ? { resolvedAddresses: toInputJson(input.resolvedAddresses) }
      : {}),
  };
}

/** Rows are never edited after they end, and there is no delete function. */
export function createScansRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      return db.scanRun.findMany({
        where: { orgId: cleanOrgId, auditId: audit.id },
        include: SCAN_RUN_INCLUDE,
        omit: SCAN_RUN_OMIT,
        orderBy: [{ queuedAt: 'desc' }, { id: 'desc' }],
        take: 100,
      });
    },

    async getById(orgId: string, scanRunId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const run = await db.scanRun.findFirst({
        where: {
          id: requireId(scanRunId, 'scanRunId'),
          orgId: cleanOrgId,
          audit: { orgId: cleanOrgId, deletedAt: null },
        },
        include: SCAN_RUN_INCLUDE,
        omit: SCAN_RUN_OMIT,
      });
      if (!run) {
        throw new NotFoundError('Scan not found');
      }
      return run;
    },

    async create(orgId: string, auditId: string, input: CreateScanRunRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      return db.$transaction(async (tx) => {
        await tx.$executeRaw(Prisma.sql`SELECT pg_advisory_xact_lock(${SCAN_ADVISORY_LOCK_KEY})`);
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);
        const target = await requireTargetInOrg(tx, cleanOrgId, input.targetId);
        const starter = await requireMemberUserInOrg(tx, cleanOrgId, input.startedById);

        // On purpose across organizations: one site is never scanned twice at the same time. The
        // refusal does not say who runs the other scan.
        const active = await tx.scanRun.findMany({
          where: { status: { in: ['QUEUED', 'RUNNING'] } },
          select: { orgId: true, status: true, plan: true },
        });
        const wanted = new Set(input.hosts);
        if (active.some((run) => planHosts(run.plan).some((host) => wanted.has(host)))) {
          throw new ConflictError('Another scan is already queued or running for this site.');
        }
        const queued = active.filter((r) => r.orgId === cleanOrgId && r.status === 'QUEUED');
        if (queued.length >= SCAN_LIMITS.maxQueuedPerOrg) {
          throw new ConflictError(
            `Your organization already has ${SCAN_LIMITS.maxQueuedPerOrg} scans waiting. Wait for one to finish.`,
          );
        }
        const run = await tx.scanRun.create({
          data: {
            orgId: cleanOrgId,
            auditId: audit.id,
            targetId: target.id,
            kind: input.kind,
            startedById: starter.userId,
            plan: toInputJson(input.plan),
          },
          include: SCAN_RUN_INCLUDE,
          omit: SCAN_RUN_OMIT,
        });
        if (input.sealHeader) {
          await tx.scanRun.update({
            where: { id: run.id },
            data: { sealedHeader: toInputJson(input.sealHeader(run.id)) },
            select: { id: true },
          });
        }
        return run;
      });
    },

    /** Stops a queued run at once and marks a running one. Returns null when it already ended. */
    async requestStop(orgId: string, scanRunId: string, userId: string, now: Date) {
      const cleanOrgId = requireOrgId(orgId);
      const id = requireId(scanRunId, 'scanRunId');
      const stopped = await db.scanRun.updateMany({
        where: { id, orgId: cleanOrgId, status: 'QUEUED' },
        data: {
          ...endData({ status: 'STOPPED', endReason: 'stopped_by_person', now }),
          stopRequestedById: userId,
        },
      });
      if (stopped.count > 0) {
        return 'stopped' as const;
      }
      const marked = await db.scanRun.updateMany({
        where: { id, orgId: cleanOrgId, status: 'RUNNING', stopRequestedById: null },
        data: { stopRequestedById: userId },
      });
      return marked.count > 0 ? ('requested' as const) : null;
    },

    /** Records a sign of life. False when the lease is wrong or the run has ended. */
    async heartbeat(
      orgId: string,
      scanRunId: string,
      input: { readonly leaseHash: string; readonly now: Date; readonly requestCount?: number },
    ): Promise<boolean> {
      const updated = await db.scanRun.updateMany({
        where: {
          id: requireId(scanRunId, 'scanRunId'),
          orgId: requireOrgId(orgId),
          status: 'RUNNING',
          leaseHash: input.leaseHash,
        },
        data: {
          heartbeatAt: input.now,
          ...(input.requestCount !== undefined ? { requestCount: input.requestCount } : {}),
        },
      });
      return updated.count > 0;
    },

    /** Hands out the sealed header once and removes it. Null when there is none (any more). */
    async takeSealedHeader(orgId: string, scanRunId: string, leaseHash: string): Promise<unknown> {
      const id = requireId(scanRunId, 'scanRunId');
      const cleanOrgId = requireOrgId(orgId);
      return db.$transaction(async (tx) => {
        const rows = await tx.$queryRaw<Array<{ sealedHeader: unknown }>>(Prisma.sql`
          SELECT "sealedHeader" FROM "ScanRun"
          WHERE "id" = ${id} AND "orgId" = ${cleanOrgId}
            AND "status" = 'RUNNING' AND "leaseHash" = ${leaseHash}
          FOR UPDATE
        `);
        const sealed = rows[0]?.sealedHeader ?? null;
        if (sealed !== null) {
          await tx.scanRun.update({
            where: { id },
            data: { sealedHeader: Prisma.DbNull },
            select: { id: true },
          });
        }
        return sealed;
      });
    },

    /** Stores the deadline worked out when the run really starts. */
    async setPlan(orgId: string, scanRunId: string, plan: unknown): Promise<void> {
      await db.scanRun.updateMany({
        where: {
          id: requireId(scanRunId, 'scanRunId'),
          orgId: requireOrgId(orgId),
          status: 'RUNNING',
        },
        data: { plan: toInputJson(plan) },
      });
    },

    /** Ends an active run without results. False when another caller ended it first. */
    async end(orgId: string, scanRunId: string, input: EndScanRunRepoInput): Promise<boolean> {
      const updated = await db.scanRun.updateMany({
        where: {
          id: requireId(scanRunId, 'scanRunId'),
          orgId: requireOrgId(orgId),
          status: { in: ['QUEUED', 'RUNNING'] },
          ...(input.leaseHash !== undefined ? { leaseHash: input.leaseHash } : {}),
        },
        data: endData(input),
      });
      return updated.count > 0;
    },

    /** Ends a run whose scan server went silent, or that nobody picked up. */
    async settleStale(orgId: string, scanRunId: string, now: Date): Promise<ScanEndReason | null> {
      const id = requireId(scanRunId, 'scanRunId');
      const cleanOrgId = requireOrgId(orgId);
      const lost = await db.scanRun.updateMany({
        where: {
          id,
          orgId: cleanOrgId,
          status: 'RUNNING',
          heartbeatAt: { lt: new Date(now.getTime() - SCAN_LIMITS.serverGivesUpAfterMs) },
        },
        data: endData({ status: 'FAILED', endReason: 'worker_lost', now }),
      });
      if (lost.count > 0) {
        return 'worker_lost';
      }
      const expired = await db.scanRun.updateMany({
        where: {
          id,
          orgId: cleanOrgId,
          status: 'QUEUED',
          queuedAt: { lt: new Date(now.getTime() - SCAN_LIMITS.queueTimeoutMs) },
        },
        data: endData({ status: 'FAILED', endReason: 'not_started_in_time', now }),
      });
      return expired.count > 0 ? 'not_started_in_time' : null;
    },

    /**
     * Ends a run and stores its evidence and draft findings in one transaction that locks the run,
     * so the same result sent twice creates nothing twice. Null when the lease is no longer valid.
     */
    async endWithResults<TPlan>(
      orgId: string,
      scanRunId: string,
      end: EndScanRunRepoInput & { readonly leaseHash: string },
      results: ScanResultsRepoInput<TPlan>,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const id = requireId(scanRunId, 'scanRunId');
      return db.$transaction(
        async (tx) => {
          const locked = await tx.$queryRaw<Array<{ auditId: string }>>(Prisma.sql`
            SELECT "auditId" FROM "ScanRun"
            WHERE "id" = ${id} AND "orgId" = ${cleanOrgId}
              AND "status" = 'RUNNING' AND "leaseHash" = ${end.leaseHash}
              AND "stopRequestedById" IS NULL
            FOR UPDATE
          `);
          const auditId = locked[0]?.auditId;
          if (auditId === undefined) {
            return null;
          }
          const audits = await tx.$queryRaw<Array<{ toolsUsed: string[] }>>(Prisma.sql`
            SELECT "toolsUsed" FROM "Audit"
            WHERE "id" = ${auditId} AND "orgId" = ${cleanOrgId}
              AND "deletedAt" IS NULL AND "status" = 'IN_PROGRESS'
            FOR UPDATE
          `);
          const audit = audits[0];
          if (!audit) {
            return null;
          }
          const evidence = await createEvidenceTx(tx, cleanOrgId, auditId, results.evidence);
          const existing = await tx.finding.findMany({
            where: { orgId: cleanOrgId, auditId },
            select: { code: true, title: true, scannerFingerprint: true },
            orderBy: { code: 'asc' },
          });
          const planned = results.planFindings(existing);
          const created = [];
          for (const finding of planned.findings) {
            created.push(await createFindingTx(tx, cleanOrgId, auditId, finding));
          }
          const newTools = results.toolsUsed.filter((tool) => !audit.toolsUsed.includes(tool));
          if (newTools.length > 0) {
            await tx.audit.update({
              where: { id: auditId },
              data: { toolsUsed: [...audit.toolsUsed, ...newTools] },
            });
          }
          await tx.scanRun.update({
            where: { id },
            data: {
              ...endData(end),
              evidenceId: evidence.id,
              resultCounts: toInputJson(results.resultCounts(planned.plan, created.length)),
            },
          });
          return { evidence, created, plan: planned.plan };
        },
        { timeout: 60_000, maxWait: 10_000 },
      );
    },
  };
}

export type ScansRepository = ReturnType<typeof createScansRepository>;
export type ScanRunRecord = Awaited<ReturnType<ScansRepository['getById']>>;
