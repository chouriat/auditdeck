'use client';

import {
  ApiClientError,
  apiClient,
  type ProposedRulesOfEngagementHtmlRequestInput,
} from '@auditdeck/api-client';

export type OpenProposedRoeDocumentResult =
  | {
      readonly kind: 'opened';
      readonly blobUrl: string;
    }
  | {
      readonly kind: 'popup_blocked';
      readonly blobUrl: string;
    }
  | {
      readonly kind: 'error';
      readonly message: string;
    };

export function revokeProposedRoeBlobUrl(blobUrl: string | null | undefined): void {
  if (typeof blobUrl === 'string' && blobUrl.startsWith('blob:')) {
    try {
      URL.revokeObjectURL(blobUrl);
    } catch {
      // Ignore revocation errors
    }
  }
}

/**
 * Shared helper for "Print changed terms for signature" in both `#audit-scope-editor` and
 * `RulesOfEngagementWorkspacePanel`:
 * 1. Opens the empty target window synchronously before the first `await` so strict popup blockers
 *    (such as Safari) bind it directly to the click gesture.
 * 2. Navigates that window to the rendered `blob:` HTML URL once the `POST` response arrives.
 * 3. Closes the empty window and returns `{ kind: 'error', message }` if the request fails.
 * 4. Returns `{ kind: 'popup_blocked', blobUrl }` if `window.open` returned `null` so the caller
 *    can render a fallback message with a direct link for a second click.
 */
export async function openProposedRulesOfEngagementDocument(options: {
  readonly auditId: string;
  readonly input: ProposedRulesOfEngagementHtmlRequestInput;
  readonly fallbackErrorMessage?: string;
}): Promise<OpenProposedRoeDocumentResult> {
  let pendingWindow: Window | null;
  try {
    pendingWindow = window.open('', '_blank');
  } catch {
    pendingWindow = null;
  }

  try {
    const html = await apiClient.audits.renderProposedRulesOfEngagementHtml(
      options.auditId,
      options.input,
    );
    const blobUrl = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));

    if (pendingWindow && !pendingWindow.closed) {
      pendingWindow.location.replace(blobUrl);
      window.setTimeout(() => revokeProposedRoeBlobUrl(blobUrl), 60_000);
      return { kind: 'opened', blobUrl };
    }

    return { kind: 'popup_blocked', blobUrl };
  } catch (err) {
    if (pendingWindow && !pendingWindow.closed) {
      try {
        pendingWindow.close();
      } catch {
        // Ignore close errors if window was already dismissed
      }
    }
    const message =
      err instanceof ApiClientError
        ? err.message
        : (options.fallbackErrorMessage ??
          'Unable to open changed rules of engagement for signature right now.');
    return { kind: 'error', message };
  }
}
