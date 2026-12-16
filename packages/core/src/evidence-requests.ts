import {
  EvidenceRequestStatus,
  EvidenceRequestStatusSchema,
  EvidenceRequestStatusValues,
  Role,
  type EvidenceRequestStatus as EvidenceRequestStatusType,
  type Role as RoleType,
} from './enums.js';
import { type ResolvedProfile } from './profile.js';

export interface EvidenceRequestSummary {
  readonly total: number;
  readonly byStatus: Readonly<Record<EvidenceRequestStatusType, number>>;
  readonly overdueCount: number;
}

export interface EvidenceRequestTransitionResult {
  readonly allowed: boolean;
  readonly reasonCode?: 'INVALID_TRANSITION' | 'FORBIDDEN_ROLE';
  readonly message?: string;
}

/**
 * Returns `true` when the resolved audit profile turns on the `evidence_requests` module
 * (SPEC FR-91, FR-97 & PLAN 5B — zero hardcoded party/objective checks).
 */
export function doesProfileIncludeEvidenceRequests(
  profile: Pick<ResolvedProfile, 'modules'>,
): boolean {
  return profile.modules.includes('evidence_requests');
}

/**
 * Returns `true` when the resolved audit profile supports audit-scoped `AUDITEE_RESPONDER`
 * invitations (enabled whenever the profile includes `evidence_requests` or `auditee_responses`;
 * SPEC FR-94, FR-97 & PLAN 5.6/5.7).
 */
export function doesProfileSupportAuditResponders(
  profile: Pick<ResolvedProfile, 'modules'>,
): boolean {
  return (
    profile.modules.includes('evidence_requests') || profile.modules.includes('auditee_responses')
  );
}

/**
 * Evaluates whether an `EvidenceRequest` on an audit is addressed to `responderUserId`:
 * - `requestedFromUserId === responderUserId`: explicitly addressed to this responder.
 * - `requestedFromUserId === null`: open to any responder invited to that audit (e.g. addressed
 *   by team/contact name or created before the invited responder accepted their email invite).
 * - `requestedFromUserId === otherUserId`: addressed to a different responder on that audit (`false`).
 */
export function isEvidenceRequestAddressedToResponder(
  request: { readonly requestedFromUserId: string | null },
  responderUserId: string,
): boolean {
  const cleanUserId = responderUserId.trim();
  if (cleanUserId.length === 0) {
    return false;
  }
  return request.requestedFromUserId === null || request.requestedFromUserId === cleanUserId;
}

/**
 * Evaluates whether `actorRole` may transition an evidence request from `fromStatus` to `toStatus`
 * (SPEC §2, FR-97 & PLAN 5.6):
 * - `AUDITEE_RESPONDER` may submit (`toStatus === 'PROVIDED'`) from `REQUESTED`, `PROVIDED`, or
 *   `REJECTED`, and cannot modify an already `ACCEPTED` request or set `ACCEPTED`/`REJECTED`/`REQUESTED`.
 * - Internal audit team roles (`OWNER`, `LEAD_AUDITOR`, `AUDITOR`) may transition across all statuses.
 */
export function canTransitionEvidenceRequest(
  fromStatus: EvidenceRequestStatusType,
  toStatus: EvidenceRequestStatusType,
  actorRole: RoleType,
): EvidenceRequestTransitionResult {
  if (
    !EvidenceRequestStatusSchema.safeParse(fromStatus).success ||
    !EvidenceRequestStatusSchema.safeParse(toStatus).success
  ) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'INVALID_TRANSITION',
      message: 'Invalid evidence request status.',
    });
  }

  if (actorRole === Role.AUDITEE_RESPONDER) {
    if (toStatus !== EvidenceRequestStatus.PROVIDED) {
      return Object.freeze({
        allowed: false,
        reasonCode: 'FORBIDDEN_ROLE',
        message: 'Auditee responders can only submit evidence requests as Provided.',
      });
    }
    if (fromStatus === EvidenceRequestStatus.ACCEPTED) {
      return Object.freeze({
        allowed: false,
        reasonCode: 'INVALID_TRANSITION',
        message: 'Evidence request has already been accepted and cannot be modified.',
      });
    }
    return Object.freeze({ allowed: true });
  }

  if (actorRole === Role.OWNER || actorRole === Role.LEAD_AUDITOR || actorRole === Role.AUDITOR) {
    return Object.freeze({ allowed: true });
  }

  return Object.freeze({
    allowed: false,
    reasonCode: 'FORBIDDEN_ROLE',
    message: 'You do not have permission to update evidence requests.',
  });
}

function toUtcDatePrefix(rawDate: string | Date): string | null {
  if (rawDate instanceof Date) {
    return Number.isNaN(rawDate.getTime()) ? null : rawDate.toISOString().slice(0, 10);
  }
  const trimmed = rawDate.trim();
  if (/^\d{4}-\d{2}-\d{2}/.test(trimmed)) {
    return trimmed.slice(0, 10);
  }
  const parsed = new Date(trimmed);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString().slice(0, 10);
}

/**
 * Summarizes evidence request counts by status and flags overdue unfulfilled (`REQUESTED` or
 * `REJECTED`) requests relative to `referenceNow` (UTC `YYYY-MM-DD`).
 */
export function summarizeEvidenceRequests(
  requests: ReadonlyArray<{
    readonly status: EvidenceRequestStatusType;
    readonly dueDate?: string | Date | null;
  }>,
  referenceNow: Date = new Date(),
): EvidenceRequestSummary {
  const counts: Record<EvidenceRequestStatusType, number> = {
    REQUESTED: 0,
    PROVIDED: 0,
    ACCEPTED: 0,
    REJECTED: 0,
  };

  const todayPrefix = referenceNow.toISOString().slice(0, 10);
  let overdueCount = 0;

  for (const req of requests) {
    const parsed = EvidenceRequestStatusSchema.safeParse(req.status);
    if (!parsed.success) {
      continue;
    }
    counts[parsed.data] += 1;

    if (
      (parsed.data === EvidenceRequestStatus.REQUESTED ||
        parsed.data === EvidenceRequestStatus.REJECTED) &&
      req.dueDate !== null &&
      req.dueDate !== undefined
    ) {
      const duePrefix = toUtcDatePrefix(req.dueDate);
      if (duePrefix !== null && duePrefix < todayPrefix) {
        overdueCount += 1;
      }
    }
  }

  const byStatus = Object.freeze(
    Object.fromEntries(EvidenceRequestStatusValues.map((st) => [st, counts[st]])) as Record<
      EvidenceRequestStatusType,
      number
    >,
  );

  return Object.freeze({
    total: requests.length,
    byStatus,
    overdueCount,
  });
}
