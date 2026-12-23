import { type RulesOfEngagement, type TargetType } from '@auditdeck/core';

import { escapeHtml, type ToHtmlOptions } from './html.js';
import { TARGET_TYPE_LABELS } from './labels.js';

export interface RulesOfEngagementHtmlTarget {
  readonly name: string;
  readonly type: TargetType;
  readonly environment: string;
  readonly identifiers?: readonly string[] | undefined;
}

export interface RulesOfEngagementHtmlContact {
  readonly name: string;
  readonly role?: string | null | undefined;
  readonly email?: string | null | undefined;
}

export interface RulesOfEngagementHtmlDocument {
  readonly organizationName: string;
  readonly clientName: string;
  readonly auditTitle: string;
  readonly leadName: string;
  readonly leadEmail?: string | null | undefined;
  readonly clientContacts?: readonly RulesOfEngagementHtmlContact[] | undefined;
  readonly authorization?:
    | {
        readonly name: string;
        readonly role: string;
        readonly date: string;
      }
    | null
    | undefined;
  readonly targets: readonly RulesOfEngagementHtmlTarget[];
  readonly scope: {
    readonly inScope: readonly string[];
    readonly outOfScope?: readonly string[] | undefined;
    readonly windowStart?: string | null | undefined;
    readonly windowEnd?: string | null | undefined;
  };
  readonly testApproach?: string | null | undefined;
  readonly rulesOfEngagement: RulesOfEngagement;
  readonly proposed?: boolean | undefined;
  readonly generatedAt?: string | null | undefined;
}

const EMBEDDED_ROE_CSS = `
  :root {
    color-scheme: light;
  }
  * {
    box-sizing: border-box;
  }
  html, body {
    margin: 0;
    padding: 0;
    background: #ffffff;
    color: #0f172a;
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 10.5pt;
    line-height: 1.5;
  }
  .roe-container {
    max-width: 920px;
    margin: 0 auto;
    padding: 32px 28px 48px;
  }
  .roe-header {
    border-bottom: 2px solid #0f172a;
    padding-bottom: 16px;
    margin-bottom: 22px;
  }
  .proposed-banner {
    border: 2px solid #b45309;
    border-radius: 6px;
    background: #fffbeb;
    color: #78350f;
    font-weight: 700;
    font-size: 10.5pt;
    padding: 10px 14px;
    margin-bottom: 18px;
  }
  h1 {
    font-size: 19pt;
    line-height: 1.25;
    margin: 0 0 8px;
    color: #0f172a;
  }
  .roe-subtitle {
    margin: 0 0 14px;
    font-size: 11pt;
    color: #334155;
  }
  h2 {
    font-size: 13pt;
    line-height: 1.3;
    margin: 24px 0 10px;
    padding-bottom: 4px;
    border-bottom: 1px solid #cbd5e1;
    color: #0f172a;
  }
  h3 {
    font-size: 10.5pt;
    line-height: 1.35;
    margin: 14px 0 6px;
    color: #1e293b;
  }
  p {
    margin: 0 0 10px;
  }
  .pre-wrap {
    white-space: pre-wrap;
  }
  .muted {
    color: #64748b;
  }
  .meta-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px 20px;
    margin: 0;
  }
  .meta-field {
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 8px 12px;
    background: #f8fafc;
  }
  .meta-field dt {
    font-size: 8.5pt;
    font-weight: 600;
    color: #475569;
    margin: 0 0 2px;
  }
  .meta-field dd {
    margin: 0;
    font-weight: 600;
    color: #0f172a;
  }
  .two-col {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
  }
  .panel {
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 12px 14px;
    background: #ffffff;
    break-inside: avoid;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 8px 0 14px;
    font-size: 9.5pt;
  }
  th, td {
    border: 1px solid #cbd5e1;
    padding: 7px 10px;
    text-align: left;
    vertical-align: top;
  }
  th {
    background: #f1f5f9;
    font-weight: 600;
    color: #0f172a;
  }
  ul {
    margin: 4px 0 10px;
    padding-left: 20px;
  }
  li {
    margin-bottom: 3px;
  }
  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 9pt;
    background: #f1f5f9;
    border: 1px solid #e2e8f0;
    border-radius: 4px;
    padding: 1px 5px;
    word-break: break-all;
  }
  .signature-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 20px;
    margin-top: 14px;
    break-inside: avoid;
  }
  .signature-box {
    border: 1px solid #0f172a;
    border-radius: 6px;
    padding: 14px 16px;
    background: #ffffff;
    break-inside: avoid;
  }
  .signature-box h3 {
    margin-top: 0;
    margin-bottom: 12px;
  }
  .signature-line {
    border-bottom: 1px solid #334155;
    min-height: 36px;
    margin-bottom: 4px;
  }
  .signature-caption {
    font-size: 8.5pt;
    color: #475569;
    margin-bottom: 12px;
  }
  @media print {
    .roe-container {
      max-width: none;
      padding: 12px 16px;
    }
    section, .panel, .signature-grid, .signature-box {
      page-break-inside: avoid;
      break-inside: avoid;
    }
  }
`;

const MONTH_NAMES = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
] as const;

function formatTextOrPlaceholder(
  value: string | null | undefined,
  placeholder = 'Not specified',
): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    return `<span class="muted">${escapeHtml(placeholder)}</span>`;
  }
  return escapeHtml(value.trim());
}

function formatTestingDateOrPlaceholder(
  value: string | null | undefined,
  placeholder = 'Not set',
): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    return `<span class="muted">${escapeHtml(placeholder)}</span>`;
  }
  const trimmed = value.trim();

  const dateOnlyMatch = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
  if (dateOnlyMatch) {
    const year = Number(dateOnlyMatch[1]);
    const monthIdx = Number(dateOnlyMatch[2]) - 1;
    const day = Number(dateOnlyMatch[3]);
    const parsedUtc = new Date(Date.UTC(year, monthIdx, day));
    if (
      !Number.isNaN(parsedUtc.getTime()) &&
      parsedUtc.getUTCFullYear() === year &&
      parsedUtc.getUTCMonth() === monthIdx &&
      parsedUtc.getUTCDate() === day
    ) {
      return escapeHtml(`${day} ${MONTH_NAMES[monthIdx]!} ${year}`);
    }
  }

  if (/^\d{4}-\d{2}-\d{2}[Tt ]/.test(trimmed)) {
    const parsed = new Date(trimmed);
    if (!Number.isNaN(parsed.getTime())) {
      const day = parsed.getUTCDate();
      const monthName = MONTH_NAMES[parsed.getUTCMonth()]!;
      const year = parsed.getUTCFullYear();
      const hours = String(parsed.getUTCHours()).padStart(2, '0');
      const minutes = String(parsed.getUTCMinutes()).padStart(2, '0');
      return escapeHtml(`${day} ${monthName} ${year}, ${hours}:${minutes} UTC`);
    }
  }

  return escapeHtml(trimmed);
}

function formatTestApproachLabel(raw: string | null | undefined): string {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return 'Not specified';
  }
  switch (raw.trim()) {
    case 'BLACK_BOX':
      return 'Black-box (unauthenticated / zero prior knowledge)';
    case 'GREY_BOX':
      return 'Grey-box (scoped credentials and partial architecture)';
    case 'WHITE_BOX':
      return 'White-box (full source, architecture, and privileged access)';
    default:
      return raw.trim();
  }
}

function renderStringList(
  items: readonly string[] | undefined,
  emptyLabel: string,
  asCode = false,
): string {
  const clean = (items ?? []).map((item) => item.trim()).filter((item) => item.length > 0);
  if (clean.length === 0) {
    return `<p class="muted">${escapeHtml(emptyLabel)}</p>`;
  }
  const lis = clean
    .map((item) =>
      asCode ? `<li><code>${escapeHtml(item)}</code></li>` : `<li>${escapeHtml(item)}</li>`,
    )
    .join('');
  return `<ul>${lis}</ul>`;
}

/**
 * Renders a standalone, print-ready HTML document for getting a penetration test's scope and
 * rules of engagement signed (`FR-111`, `PENTEST-SPEC 10.2`).
 *
 * All dynamic text is escaped via `escapeHtml`, optional CSP `cspNonce` is placed on `<style>`,
 * and zero external assets are referenced.
 */
export function toRulesOfEngagementHtml(
  doc: RulesOfEngagementHtmlDocument,
  options?: ToHtmlOptions,
): string {
  const nonceAttr =
    options?.cspNonce && options.cspNonce.length > 0
      ? ` nonce="${escapeHtml(options.cspNonce)}"`
      : '';

  const roe = doc.rulesOfEngagement;
  const pageTitle =
    doc.auditTitle.trim().length > 0
      ? `Rules of engagement, for signature — ${doc.auditTitle.trim()}`
      : 'Rules of engagement, for signature';

  const leadDisplay =
    doc.leadEmail && doc.leadEmail.trim().length > 0
      ? `${doc.leadName.trim()} (${doc.leadEmail.trim()})`
      : doc.leadName.trim();

  const targetsHtml =
    doc.targets.length === 0
      ? '<p class="muted">No targets attached to this audit.</p>'
      : [
          '<table><thead><tr><th scope="col">Target</th><th scope="col">Type</th><th scope="col">Environment</th><th scope="col">Identifiers</th></tr></thead><tbody>',
          ...doc.targets.map((target) => {
            const ids = (target.identifiers ?? [])
              .map((id) => id.trim())
              .filter((id) => id.length > 0);
            const idsCell =
              ids.length > 0
                ? ids.map((id) => `<code>${escapeHtml(id)}</code>`).join(', ')
                : '<span class="muted">—</span>';
            const typeLabel = Object.hasOwn(TARGET_TYPE_LABELS, target.type)
              ? TARGET_TYPE_LABELS[target.type]
              : target.type;
            return `<tr><td>${escapeHtml(target.name)}</td><td>${escapeHtml(typeLabel)}</td><td>${escapeHtml(target.environment)}</td><td>${idsCell}</td></tr>`;
          }),
          '</tbody></table>',
        ].join('');

  const clientContacts = doc.clientContacts ?? [];
  const contactsRows: string[] = [
    `<tr><th scope="row">Emergency stop contact</th><td>${escapeHtml(roe.emergencyStopContact)}</td></tr>`,
    `<tr><th scope="row">Test lead</th><td>${escapeHtml(leadDisplay)}</td></tr>`,
  ];
  if (doc.authorization) {
    contactsRows.push(
      `<tr><th scope="row">Engagement authorizer</th><td>${escapeHtml(doc.authorization.name)} — ${escapeHtml(doc.authorization.role)} (${escapeHtml(doc.authorization.date)})</td></tr>`,
    );
  }
  if (clientContacts.length > 0) {
    const formattedContacts = clientContacts
      .map((contact) => {
        const parts = [escapeHtml(contact.name)];
        if (contact.role && contact.role.trim().length > 0) {
          parts.push(escapeHtml(contact.role.trim()));
        }
        if (contact.email && contact.email.trim().length > 0) {
          parts.push(`<code>${escapeHtml(contact.email.trim())}</code>`);
        }
        return `<li>${parts.join(' · ')}</li>`;
      })
      .join('');
    contactsRows.push(
      `<tr><th scope="row">Client contacts</th><td><ul>${formattedContacts}</ul></td></tr>`,
    );
  }

  const isProposed = doc.proposed === true;
  const proposedBannerHtml = isProposed
    ? '<div class="proposed-banner" role="note">Proposed terms, not in force until signed</div>'
    : '';
  const clientSignerNameHtml = isProposed
    ? formatTextOrPlaceholder(undefined, '______________________________')
    : formatTextOrPlaceholder(roe.signedBy, '______________________________');

  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8" />',
    '<meta name="viewport" content="width=device-width, initial-scale=1" />',
    `<title>${escapeHtml(pageTitle)}</title>`,
    `<style${nonceAttr}>${EMBEDDED_ROE_CSS}</style>`,
    '</head>',
    '<body>',
    '<main class="roe-container">',
    ...(proposedBannerHtml ? [proposedBannerHtml] : []),
    '<header class="roe-header">',
    '<h1>Rules of engagement, for signature</h1>',
    `<p class="roe-subtitle">${escapeHtml(doc.auditTitle)}</p>`,
    '<dl class="meta-grid">',
    `<div class="meta-field"><dt>Testing organization</dt><dd>${escapeHtml(doc.organizationName)}</dd></div>`,
    `<div class="meta-field"><dt>Client</dt><dd>${escapeHtml(doc.clientName)}</dd></div>`,
    `<div class="meta-field"><dt>Test lead</dt><dd>${escapeHtml(leadDisplay)}</dd></div>`,
    `<div class="meta-field"><dt>Test approach</dt><dd>${escapeHtml(formatTestApproachLabel(doc.testApproach))}</dd></div>`,
    '</dl>',
    '</header>',
    '<section>',
    '<h2>Targets</h2>',
    targetsHtml,
    '</section>',
    '<section>',
    '<h2>Scope and testing dates</h2>',
    '<dl class="meta-grid">',
    `<div class="meta-field"><dt>Testing start date</dt><dd>${formatTestingDateOrPlaceholder(doc.scope.windowStart, 'Not set')}</dd></div>`,
    `<div class="meta-field"><dt>Testing end date</dt><dd>${formatTestingDateOrPlaceholder(doc.scope.windowEnd, 'Not set')}</dd></div>`,
    '</dl>',
    `<p style="margin-top:10px;"><strong>Permitted testing windows:</strong> ${formatTextOrPlaceholder(roe.testingWindows, 'No time-of-day restriction specified')}</p>`,
    '<div class="two-col">',
    `<div class="panel"><h3>In scope</h3>${renderStringList(doc.scope.inScope, 'No in-scope items recorded.', true)}</div>`,
    `<div class="panel"><h3>Out of scope</h3>${renderStringList(doc.scope.outOfScope, 'No explicit exclusions recorded.', true)}</div>`,
    '</div>',
    '</section>',
    '<section>',
    '<h2>Techniques and source IP addresses</h2>',
    '<div class="two-col">',
    `<div class="panel"><h3>Allowed techniques</h3>${renderStringList(roe.allowedTechniques, 'None recorded.')}</div>`,
    `<div class="panel"><h3>Forbidden techniques</h3>${renderStringList(roe.forbiddenTechniques, 'None recorded.')}</div>`,
    '</div>',
    '<div class="panel" style="margin-top:14px;">',
    '<h3>Source IP addresses and CIDR ranges</h3>',
    renderStringList(roe.sourceIps, 'No fixed source IP ranges specified.', true),
    '</div>',
    '</section>',
    '<section>',
    '<h2>Contacts</h2>',
    `<table><tbody>${contactsRows.join('')}</tbody></table>`,
    '</section>',
    '<section>',
    '<h2>Safeguards, permissions, and stop conditions</h2>',
    '<div class="panel" style="margin-bottom:12px;">',
    '<h3>Data handling</h3>',
    `<p class="pre-wrap">${escapeHtml(roe.dataHandling)}</p>`,
    '</div>',
    '<div class="panel" style="margin-bottom:12px;">',
    '<h3>Third-party permission</h3>',
    `<p class="pre-wrap">${formatTextOrPlaceholder(roe.thirdPartyPermission, 'None recorded.')}</p>`,
    '</div>',
    '<div class="panel">',
    '<h3>Stop conditions</h3>',
    `<p class="pre-wrap">${formatTextOrPlaceholder(roe.stopConditions, 'None recorded.')}</p>`,
    '</div>',
    '</section>',
    '<section>',
    '<h2>Signatures</h2>',
    '<p>By signing below, the client authorizes the testing organization to perform the techniques listed above against the in-scope targets during the agreed testing dates.</p>',
    '<div class="signature-grid">',
    '<div class="signature-box">',
    '<h3>Client signature</h3>',
    '<div class="signature-line"></div>',
    '<div class="signature-caption">Authorized client signature</div>',
    `<p><strong>Name and title:</strong> ${clientSignerNameHtml}</p>`,
    `<p><strong>Client:</strong> ${escapeHtml(doc.clientName)}</p>`,
    '<p><strong>Date:</strong> <span class="muted">______________________________</span></p>',
    '</div>',
    '<div class="signature-box">',
    '<h3>Test lead signature</h3>',
    '<div class="signature-line"></div>',
    '<div class="signature-caption">Test lead signature</div>',
    `<p><strong>Name:</strong> ${escapeHtml(doc.leadName)}</p>`,
    `<p><strong>Organization:</strong> ${escapeHtml(doc.organizationName)}</p>`,
    '<p><strong>Date:</strong> <span class="muted">______________________________</span></p>',
    '</div>',
    '</div>',
    '</section>',
    '</main>',
    '</body>',
    '</html>\n',
  ].join('\n');
}
