/** What a finished scan leaves behind: which parser reads it and what a person is told (FR-123). */
import {
  SCANNER_IMPORT_LIMITS,
  SCANNER_LABELS,
  type ScannerFormat,
  type ScannerImportPlanEntry,
  type ScannerName,
} from './scanner-import.js';

import type { OpenPortList } from './port-scan.js';
import type { ScanRunKind } from './scan-plan.js';

export const SCAN_KIND_FORMATS: Readonly<Record<ScanRunKind, ScannerFormat>> = Object.freeze({
  KNOWN_VULNERABILITIES: 'nuclei_jsonl',
  WEBSITE_PASSIVE: 'zap_json',
  WEBSITE_ACTIVE: 'zap_json',
  OPEN_PORTS: 'naabu_jsonl',
});

/** What a scan of this kind cannot see. Shown with its results. */
export const SCAN_KIND_RESULT_NOTES: Partial<Readonly<Record<ScanRunKind, string>>> = Object.freeze(
  {
    WEBSITE_PASSIVE: 'Pages built by JavaScript in the browser may have been missed.',
    WEBSITE_ACTIVE: 'Pages built by JavaScript in the browser may have been missed.',
    OPEN_PORTS:
      'The scan checks about 1,000 common TCP ports. On a server of a content delivery network it checks only ports 80 and 443.',
  },
);

export interface ScanResultCounts {
  /** Issues that could become findings. Informational results are counted apart. */
  readonly found: number;
  readonly created: number;
  readonly alreadyRecorded: number;
  readonly informational: number;
  /** Left out because one scan creates at most `SCANNER_IMPORT_LIMITS.maxIssues` findings. */
  readonly overLimit: number;
  /** Port scans only: every open port, also the ones that are no finding. */
  readonly openPorts?: readonly OpenPortList[];
}

export function countScanResults(
  plan: readonly Pick<ScannerImportPlanEntry, 'skip'>[],
  created: number,
): ScanResultCounts {
  const count = (...reasons: readonly ScannerImportPlanEntry['skip'][]) =>
    plan.filter((entry) => reasons.includes(entry.skip)).length;
  const informational = count('informational');
  return {
    found: plan.length - informational,
    created,
    alreadyRecorded: count('already_imported', 'same_title'),
    informational,
    overLimit: count('limit'),
  };
}

/** For example "12 found, 9 new, 3 already recorded." */
export function describeScanCounts(counts: ScanResultCounts): string {
  if (counts.openPorts) {
    return describePortCounts(counts, counts.openPorts);
  }
  const parts =
    counts.found === 0
      ? ['No findings.']
      : [
          `${counts.found} found, ${counts.created} new, ${counts.alreadyRecorded} already recorded.`,
        ];
  if (counts.overLimit > 0) {
    parts.push(
      `${counts.overLimit} left out, because one scan adds at most ${SCANNER_IMPORT_LIMITS.maxIssues} findings.`,
    );
  }
  if (counts.informational > 0) {
    parts.push(
      `${counts.informational} informational ${counts.informational === 1 ? 'result is' : 'results are'} only in the raw file.`,
    );
  }
  return parts.join(' ');
}

function describePortCounts(counts: ScanResultCounts, servers: readonly OpenPortList[]): string {
  const open = servers.reduce((sum, server) => sum + server.ports.length, 0);
  if (open === 0) {
    return 'No open ports.';
  }
  const ports = `${open} open ${open === 1 ? 'port' : 'ports'}`;
  return counts.found === 0
    ? `${ports}, nothing unusual for a website.`
    : `${ports}. ${counts.found} should not be open to the internet: ${counts.created} new, ${counts.alreadyRecorded} already recorded.`;
}

/** The scanner behind a finding, from the fingerprint that an import or a scan stored on it. */
export function scannerFromFingerprint(fingerprint: string | null | undefined): ScannerName | null {
  const name = fingerprint?.split(':', 1)[0] ?? '';
  return isScannerName(name) ? name : null;
}

export function isScannerName(value: string): value is ScannerName {
  return Object.hasOwn(SCANNER_LABELS, value);
}
