import {
  SCAN_LEASE_HEADER,
  ScanClaimResponseSchema,
  ScanHeartbeatResponseSchema,
  type ScanHeartbeatInput,
  type ScanHeartbeatResponse,
  type ScanJob,
  type ScanResultRequestInput,
} from '@auditdeck/core';

export type Lease = Pick<ScanJob, 'runId' | 'lease'>;

/** AuditDeck answered, but not with 200. */
export class ApiStatusError extends Error {
  public constructor(public readonly status: number) {
    super(`AuditDeck answered ${status}`);
    this.name = 'ApiStatusError';
  }
}

/** The scan server calls AuditDeck; AuditDeck never calls the scan server. */
export class AuditDeckApi {
  public constructor(
    private readonly options: { readonly auditDeckUrl: URL; readonly token: string },
  ) {}

  public async claim(): Promise<ScanJob | null> {
    return ScanClaimResponseSchema.parse(await this.post('claim', {}, { timeoutMs: 20_000 })).job;
  }

  public async heartbeat(lease: Lease, input: ScanHeartbeatInput): Promise<ScanHeartbeatResponse> {
    return ScanHeartbeatResponseSchema.parse(
      await this.post(`runs/${encodeURIComponent(lease.runId)}/heartbeat`, input, {
        lease: lease.lease,
        timeoutMs: 8000,
      }),
    );
  }

  public async result(lease: Lease, input: ScanResultRequestInput): Promise<void> {
    await this.post(`runs/${encodeURIComponent(lease.runId)}/result`, input, {
      lease: lease.lease,
      timeoutMs: 60_000,
    });
  }

  private async post(
    path: string,
    body: unknown,
    options: { readonly lease?: string; readonly timeoutMs: number },
  ): Promise<unknown> {
    const response = await fetch(
      new URL(`/api/v1/scan-worker/${path}`, this.options.auditDeckUrl),
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.options.token}`,
          'Content-Type': 'application/json',
          ...(options.lease ? { [SCAN_LEASE_HEADER]: options.lease } : {}),
        },
        body: JSON.stringify(body),
        // A redirect could carry the token to another server.
        redirect: 'error',
        signal: AbortSignal.timeout(options.timeoutMs),
      },
    );
    if (!response.ok) {
      await response.body?.cancel();
      throw new ApiStatusError(response.status);
    }
    return response.json();
  }
}
