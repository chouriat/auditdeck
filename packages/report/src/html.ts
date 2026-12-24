import {
  FindingClassificationValues,
  REPORT_SECTION_ORDER,
  RiskLevelValues,
  riskLevel,
  riskScore,
  type ReportChecklistItemLine,
  type ReportChecklistsBlock,
  type ReportModel,
  type ReportSection,
  type RiskLevel,
  type RiskMatrix,
} from '@auditdeck/core';

import {
  ACTION_STATUS_LABELS,
  AUTOMATED_SCANNING_NOT_PERMITTED_TEXT,
  CAP_DECISION_LABELS,
  CLASSIFICATION_LABELS,
  CONTROL_STATUS_LABELS,
  CVSS_SEVERITY_LABELS,
  DEADLINE_STATUS_LABELS,
  describeAutomatedScanning,
  EVIDENCE_REQUEST_STATUS_LABELS,
  FINDING_STATUS_LABELS,
  formatAccreditationLabel,
  formatAuditPurposeLabel,
  formatByteCount,
  formatDisplayReportTitle,
  formatEngagementTypeLabel,
  formatHumanDateOrDateTime,
  formatItemResultLabel,
  formatNotRepeatedChecksLabel,
  formatRatePercent,
  formatRiskMethodologyLabel,
  formatTestApproachLabel,
  IMPACT_AXIS_LABELS,
  LIKELIHOOD_AXIS_LABELS,
  lookupLabel,
  OBJECTIVE_LABELS,
  OPINION_LABELS,
  PARTY_LABELS,
  resolveAttackStepEvidenceLabels,
  resolveFollowUpTargetLabels,
  resolveKeyRecommendationFindingCodes,
  RETEST_OUTCOME_LABELS,
  RISK_LEVEL_LABELS,
  RISK_STATUS_LABELS,
  RISK_TREATMENT_LABELS,
  SCHEDULED_AUDIT_KIND_LABELS,
  SE_CAMPAIGN_TYPE_LABELS,
  splitRichParagraphs,
  TARGET_TYPE_LABELS,
  TRIGGER_LABELS,
} from './labels.js';

export interface ToHtmlOptions {
  /** Optional CSP nonce attribute applied to the embedded `<style>` tag. */
  readonly cspNonce?: string;
}

/** Escapes `&`, `<`, `>`, `"`, and `'` for safe HTML text and attribute interpolation. */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function htmlCell(value: string | number | null | undefined): string {
  if (value === null || value === undefined) {
    return '<span class="muted">—</span>';
  }
  const text = String(value).trim();
  if (text.length === 0) {
    return '<span class="muted">—</span>';
  }
  return escapeHtml(text);
}

function riskBadgeHtml(level: RiskLevel, detail?: string): string {
  const safeLevel = String(level).toLowerCase();
  const cls = `badge badge-risk-${safeLevel}`;
  const baseLabel = lookupLabel(RISK_LEVEL_LABELS, level);
  const label = detail ? `${baseLabel} (${detail})` : baseLabel;
  return `<span class="${cls}">${escapeHtml(label)}</span>`;
}

const EMBEDDED_REPORT_CSS = `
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
  .report-container {
    max-width: 1040px;
    margin: 0 auto;
    padding: 32px 28px 48px;
  }
  .report-header {
    border-bottom: 2px solid #0f172a;
    padding-bottom: 18px;
    margin-bottom: 24px;
  }
  h1 {
    font-size: 20pt;
    line-height: 1.25;
    margin: 0 0 14px;
    color: #0f172a;
  }
  h2 {
    font-size: 14pt;
    line-height: 1.3;
    margin: 28px 0 10px;
    padding-bottom: 5px;
    border-bottom: 1px solid #cbd5e1;
    color: #0f172a;
  }
  h3 {
    font-size: 11.5pt;
    line-height: 1.35;
    margin: 18px 0 8px;
    color: #1e293b;
  }
  h4 {
    font-size: 10.5pt;
    line-height: 1.35;
    margin: 14px 0 6px;
    color: #1e293b;
  }
  p {
    margin: 6px 0 10px;
  }
  ul, ol {
    margin: 6px 0 12px;
    padding-left: 22px;
  }
  li {
    margin-bottom: 4px;
  }
  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    font-size: 0.9em;
    background: #f1f5f9;
    border: 1px solid #e2e8f0;
    border-radius: 3px;
    padding: 1px 4px;
    word-break: break-all;
  }
  .muted {
    color: #475569;
  }
  .empty-note {
    color: #475569;
    font-style: italic;
    margin: 6px 0 12px;
  }
  .footnote {
    margin-top: 10px;
    padding: 8px 12px;
    border-left: 3px solid #475569;
    background: #f8fafc;
    color: #334155;
    font-size: 9.5pt;
  }
  .cover-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px 20px;
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 14px 16px;
    margin: 12px 0 0;
  }
  .cover-field {
    margin: 0;
  }
  .cover-field dt {
    font-size: 8.5pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #475569;
    margin: 0;
  }
  .cover-field dd {
    margin: 2px 0 0;
    font-size: 10pt;
    color: #0f172a;
    word-break: break-word;
  }
  .kv-list {
    list-style: none;
    padding-left: 0;
    margin: 8px 0 14px;
  }
  .kv-list li {
    margin-bottom: 5px;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0 16px;
    font-size: 9.5pt;
  }
  th, td {
    border: 1px solid #cbd5e1;
    padding: 6px 8px;
    text-align: left;
    vertical-align: top;
  }
  th {
    background: #f1f5f9;
    color: #0f172a;
    font-weight: 700;
    word-break: normal;
    overflow-wrap: normal;
  }
  td {
    overflow-wrap: anywhere;
    word-break: normal;
  }
  td.num, th.num {
    text-align: right;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  th.nowrap, td.nowrap, span.nowrap {
    white-space: nowrap;
    overflow-wrap: normal;
    word-break: normal;
  }
  th.nowrap code, td.nowrap code, span.nowrap code {
    word-break: normal;
  }
  td.wrap-anywhere {
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .matrix-table th, .matrix-table td {
    text-align: center;
    vertical-align: middle;
  }
  .matrix-table th.axis-row {
    text-align: left;
    width: 22%;
  }
  .matrix-cell-critical {
    background: #fef2f2;
    color: #991b1b;
    font-weight: 700;
  }
  .matrix-cell-high {
    background: #fff7ed;
    color: #9a3412;
    font-weight: 700;
  }
  .matrix-cell-medium {
    background: #fefce8;
    color: #854d0e;
    font-weight: 700;
  }
  .matrix-cell-low {
    background: #f0fdf4;
    color: #166534;
    font-weight: 700;
  }
  .matrix-cell-zero {
    background: #ffffff;
    color: #64748b;
  }
  .badge {
    display: inline-block;
    padding: 1px 7px;
    border-radius: 999px;
    font-size: 8.5pt;
    font-weight: 700;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .badge-risk-critical {
    background: #fef2f2;
    color: #991b1b;
    border-color: #fecaca;
  }
  .badge-risk-high {
    background: #fff7ed;
    color: #9a3412;
    border-color: #fed7aa;
  }
  .badge-risk-medium {
    background: #fefce8;
    color: #854d0e;
    border-color: #fef08a;
  }
  .badge-risk-low {
    background: #f0fdf4;
    color: #166534;
    border-color: #bbf7d0;
  }
  .badge-neutral {
    background: #f1f5f9;
    color: #334155;
    border-color: #cbd5e1;
  }
  .checklist-list {
    list-style: none;
    padding-left: 0;
    margin: 8px 0 14px;
  }
  .checklist-item {
    padding: 5px 8px;
    border-bottom: 1px solid #e2e8f0;
  }
  .checklist-item:last-child {
    border-bottom: none;
  }
  .opinion-box {
    border: 1px solid #94a3b8;
    background: #f8fafc;
    border-radius: 6px;
    padding: 12px 14px;
    margin: 10px 0 14px;
  }
  .narrative-list {
    margin: 8px 0 14px;
    padding-left: 22px;
  }
  .narrative-list li {
    margin-bottom: 8px;
  }
  .narrative-list code {
    word-break: normal;
    overflow-wrap: anywhere;
  }
  .finding-detail {
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 14px 16px;
    margin: 14px 0 18px;
    background: #ffffff;
  }
  .finding-detail-header {
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 8px;
    margin-bottom: 10px;
  }
  .finding-detail-header h3 {
    margin: 0 0 6px;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .multiline-para {
    white-space: pre-line;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .recommendation-list li {
    margin-bottom: 8px;
  }
  .recommendation-list p.multiline-para {
    margin: 0 0 6px;
  }
  .recommendation-list p.multiline-para:last-child {
    margin-bottom: 0;
  }
  .actions-table .col-action {
    width: 32%;
  }
  .actions-table .col-findings {
    min-width: 72px;
  }
  .actions-table .col-owner {
    width: 15%;
    min-width: 84px;
  }
  .actions-table .col-resources {
    width: 15%;
    min-width: 84px;
  }
  .actions-table .action-title {
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .actions-table .action-desc {
    margin: 4px 0 0;
  }
  .se-table {
    font-size: 8.5pt;
  }
  .se-table th, .se-table td {
    padding: 4px 5px;
  }
  .finding-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 12px;
    font-size: 9.5pt;
    color: #334155;
    margin: 4px 0 0;
  }
  .proof-block {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    font-size: 8.5pt;
    line-height: 1.45;
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 4px;
    padding: 10px 12px;
    margin: 6px 0 12px;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  @page {
    size: A4;
    margin: 16mm 14mm;
  }
  @media print {
    html, body {
      font-size: 9.5pt;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .report-container {
      max-width: none;
      padding: 0;
    }
    h2, h3, h4, .section-lead {
      break-after: avoid;
      page-break-after: avoid;
    }
    tr, .matrix-table, .checklist-item, .opinion-box, .cover-grid {
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .finding-detail-header {
      break-inside: avoid;
      page-break-inside: avoid;
      break-after: avoid;
      page-break-after: avoid;
    }
    .finding-detail, .proof-block {
      break-inside: auto;
      page-break-inside: auto;
    }
    table {
      font-size: 8.5pt;
    }
    th, td {
      padding: 4px 6px;
    }
    .se-table {
      font-size: 8pt;
    }
    .se-table th, .se-table td {
      padding: 3px 4px;
    }
  }
`.trim();

function renderMatrixHtmlTable(matrix: RiskMatrix, caption: string): string {
  const rows: string[] = [];
  for (let likelihood = 5; likelihood >= 1; likelihood -= 1) {
    const row = matrix[likelihood - 1] ?? [0, 0, 0, 0, 0];
    const cells: string[] = [];
    for (let impact = 1; impact <= 5; impact += 1) {
      const count = row[impact - 1] ?? 0;
      const lvl = riskLevel(riskScore(likelihood, impact));
      const cellClass = count === 0 ? 'matrix-cell-zero' : `matrix-cell-${lvl.toLowerCase()}`;
      cells.push(
        `<td class="${cellClass}">${count}${count > 0 ? ` <span class="muted">(${escapeHtml(RISK_LEVEL_LABELS[lvl])})</span>` : ''}</td>`,
      );
    }
    rows.push(
      `<tr><th scope="row" class="axis-row">${escapeHtml(LIKELIHOOD_AXIS_LABELS[likelihood] ?? String(likelihood))}</th>${cells.join('')}</tr>`,
    );
  }

  return [
    `<table class="matrix-table" aria-label="${escapeHtml(caption)}">`,
    '<thead><tr>',
    '<th scope="col" class="axis-row">Likelihood \\ Impact</th>',
    `<th scope="col">${escapeHtml(IMPACT_AXIS_LABELS[1] ?? '1')}</th>`,
    `<th scope="col">${escapeHtml(IMPACT_AXIS_LABELS[2] ?? '2')}</th>`,
    `<th scope="col">${escapeHtml(IMPACT_AXIS_LABELS[3] ?? '3')}</th>`,
    `<th scope="col">${escapeHtml(IMPACT_AXIS_LABELS[4] ?? '4')}</th>`,
    `<th scope="col">${escapeHtml(IMPACT_AXIS_LABELS[5] ?? '5')}</th>`,
    '</tr></thead>',
    `<tbody>${rows.join('')}</tbody>`,
    '</table>',
  ].join('');
}

function renderChecklistItemHtml(item: ReportChecklistItemLine): string {
  const customTag = item.isCustom ? ' <span class="badge badge-neutral">Custom</span>' : '';
  const noteHtml = item.note ? ` <span class="muted">— ${escapeHtml(item.note)}</span>` : '';
  return `<li class="checklist-item"><span aria-hidden="true">${escapeHtml(item.icon)}</span> <strong>${escapeHtml(item.itemKey)}</strong> ${escapeHtml(item.title)} <span class="badge badge-neutral">${escapeHtml(formatItemResultLabel(item.result))}</span>${customTag}${noteHtml}</li>`;
}

function renderChecklistsHtml(checklists: ReportChecklistsBlock): string {
  const parts: string[] = [
    '<section data-section="area_checklists">',
    '<h2>Audit Checklists</h2>',
    `<p>Overall checklist completion: <strong>${checklists.overallProgress.completed}/${checklists.overallProgress.total} (${checklists.overallProgress.percent}%)</strong></p>`,
  ];

  for (const tpl of checklists.templates) {
    parts.push(
      `<h3>Template: ${escapeHtml(tpl.templateName)} (<code>${escapeHtml(tpl.templateKey)}</code> v${tpl.version}) — ${tpl.progress.completed}/${tpl.progress.total} (${tpl.progress.percent}%)</h3>`,
    );

    for (const area of tpl.areas) {
      const progressSuffix = area.progress
        ? ` (${area.progress.completed}/${area.progress.total} · ${area.progress.percent}%)`
        : '';
      parts.push(
        `<h4>Area ${area.number}: ${escapeHtml(area.title)} (<code>${escapeHtml(area.areaKey)}</code>)${escapeHtml(progressSuffix)}</h4>`,
      );
      if (area.objective.trim().length > 0) {
        parts.push(`<p class="muted"><em>Objective:</em> ${escapeHtml(area.objective)}</p>`);
      }
      const notRepeatedCount = area.notRepeatedCount ?? 0;
      if (!area.hasApplicableItems) {
        parts.push(
          `<p class="empty-note">${escapeHtml(area.emptyStateLabel ?? 'No applicable items')}</p>`,
        );
      } else if (area.items.length === 0 && notRepeatedCount > 0) {
        parts.push(
          `<p class="empty-note">${escapeHtml(formatNotRepeatedChecksLabel(notRepeatedCount))}</p>`,
        );
      } else if (area.items.length === 0) {
        parts.push(
          `<p class="empty-note">${escapeHtml(area.emptyStateLabel ?? 'No applicable items')}</p>`,
        );
      } else {
        const notRepeatedRow =
          notRepeatedCount > 0
            ? `<li class="checklist-item muted"><em>${escapeHtml(formatNotRepeatedChecksLabel(notRepeatedCount))}</em></li>`
            : '';
        parts.push(
          `<ul class="checklist-list">${area.items.map(renderChecklistItemHtml).join('')}${notRepeatedRow}</ul>`,
        );
      }
    }
  }

  if (checklists.customItems.length > 0) {
    parts.push(
      '<h3>Additional Custom Audit Checks</h3>',
      `<ul class="checklist-list">${checklists.customItems.map(renderChecklistItemHtml).join('')}</ul>`,
    );
  }

  parts.push('</section>');
  return parts.join('\n');
}

function renderProfileSectionHtml(
  section: ReportSection,
  evidenceFileNameById: ReadonlyMap<string, string>,
): string {
  switch (section.key) {
    case 'assessor_statement': {
      const items: string[] = [
        `<li><strong>Assessing Firm:</strong> ${htmlCell(section.assessorFirm)}</li>`,
      ];
      if (section.accreditation) {
        items.push(
          `<li><strong>Accreditation:</strong> ${escapeHtml(formatAccreditationLabel(section.accreditation))}</li>`,
        );
      }
      if (section.engagementType) {
        items.push(
          `<li><strong>Engagement Type:</strong> ${escapeHtml(formatEngagementTypeLabel(section.engagementType))}</li>`,
        );
      }
      if (section.periodUnderReview) {
        const startLabel =
          formatHumanDateOrDateTime(section.periodUnderReview.start) ??
          section.periodUnderReview.start;
        const endLabel =
          formatHumanDateOrDateTime(section.periodUnderReview.end) ?? section.periodUnderReview.end;
        items.push(
          `<li><strong>Period Under Review:</strong> ${escapeHtml(startLabel)} to ${escapeHtml(endLabel)}</li>`,
        );
      }
      if (section.samplingMethod) {
        items.push(
          `<li><strong>Sampling Method:</strong> ${escapeHtml(section.samplingMethod)}</li>`,
        );
      }
      if (section.independenceDeclaration) {
        items.push(
          `<li><strong>Independence Declaration:</strong> ${escapeHtml(section.independenceDeclaration)}</li>`,
        );
      }
      return `<section data-section="assessor_statement"><h2>Assessor Statement &amp; Independence</h2><ul class="kv-list">${items.join('')}</ul></section>`;
    }

    case 'opinion': {
      const parts: string[] = [
        '<section data-section="opinion">',
        '<h2>Audit Opinion &amp; Conformity Summary</h2>',
      ];
      if (section.opinion) {
        const decidedAtLabel =
          formatHumanDateOrDateTime(section.opinion.decidedAt) ?? section.opinion.decidedAt;
        parts.push(
          '<div class="opinion-box">',
          `<p><strong>Overall Opinion:</strong> ${escapeHtml(lookupLabel(OPINION_LABELS, section.opinion.value))}</p>`,
          `<p><strong>Opinion Statement:</strong> ${escapeHtml(section.opinion.statement)}</p>`,
          ...(section.opinion.decidedBy
            ? [`<p><strong>Decided By:</strong> ${escapeHtml(section.opinion.decidedBy)}</p>`]
            : []),
          ...(decidedAtLabel
            ? [`<p><strong>Decision Date:</strong> ${escapeHtml(decidedAtLabel)}</p>`]
            : []),
          '</div>',
        );
      } else {
        parts.push('<p class="empty-note">No formal audit opinion recorded yet.</p>');
      }

      parts.push(
        '<table><thead><tr><th scope="col">Conformity Classification</th><th scope="col" class="num">Count</th></tr></thead><tbody>',
        ...FindingClassificationValues.map(
          (cls) =>
            `<tr><td>${escapeHtml(lookupLabel(CLASSIFICATION_LABELS, cls))}</td><td class="num">${section.classificationCounts[cls]}</td></tr>`,
        ),
        '</tbody></table></section>',
      );
      return parts.join('\n');
    }

    case 'trigger_summary': {
      const items: string[] = [
        `<li><strong>Trigger:</strong> ${
          section.trigger
            ? escapeHtml(lookupLabel(TRIGGER_LABELS, section.trigger))
            : '<span class="muted">—</span>'
        }</li>`,
      ];
      if (section.triggerDate) {
        const eventDateLabel =
          formatHumanDateOrDateTime(section.triggerDate) ?? section.triggerDate;
        items.push(`<li><strong>Event Date:</strong> ${escapeHtml(eventDateLabel)}</li>`);
      }
      if (section.deadline) {
        const deadlineLabel = formatHumanDateOrDateTime(section.deadline) ?? section.deadline;
        const statusBadge = section.deadlineStatus
          ? ` — <strong>${escapeHtml(lookupLabel(DEADLINE_STATUS_LABELS, section.deadlineStatus))}</strong>`
          : '';
        items.push(
          `<li><strong>Review Deadline:</strong> ${escapeHtml(deadlineLabel)}${statusBadge}</li>`,
        );
      }
      if (section.triggerReference) {
        items.push(`<li><strong>Reference:</strong> ${escapeHtml(section.triggerReference)}</li>`);
      }
      if (section.description) {
        items.push(`<li><strong>Summary:</strong> ${escapeHtml(section.description)}</li>`);
      }
      return `<section data-section="trigger_summary"><h2>Event Trigger Summary</h2><ul class="kv-list">${items.join('')}</ul></section>`;
    }

    case 'timeline': {
      const parts: string[] = [
        '<section data-section="timeline">',
        '<h2>Event &amp; Incident Timeline</h2>',
      ];
      if (section.entries.length === 0) {
        parts.push('<p class="empty-note">No timeline entries recorded.</p></section>');
        return parts.join('\n');
      }
      parts.push(
        '<table><thead><tr><th scope="col" class="nowrap">Timestamp (UTC)</th><th scope="col">Description</th><th scope="col">Source</th><th scope="col">Evidence IDs</th></tr></thead><tbody>',
        ...section.entries.map(
          (entry) =>
            `<tr><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(entry.at))}</td><td>${htmlCell(entry.description)}</td><td>${htmlCell(entry.source)}</td><td>${htmlCell(entry.evidenceIds.join(', ') || null)}</td></tr>`,
        ),
        '</tbody></table></section>',
      );
      return parts.join('\n');
    }

    case 'root_cause_and_lessons': {
      return [
        '<section data-section="root_cause_and_lessons">',
        '<h2>Root Cause &amp; Lessons Learned</h2>',
        '<ul class="kv-list">',
        `<li><strong>Root Cause:</strong> ${section.rootCause ? escapeHtml(section.rootCause) : '<span class="muted">Not recorded</span>'}</li>`,
        `<li><strong>Lessons Learned:</strong> ${section.lessonsLearned ? escapeHtml(section.lessonsLearned) : '<span class="muted">Not recorded</span>'}</li>`,
        '</ul></section>',
      ].join('\n');
    }

    case 'contract_requirements': {
      const parts: string[] = [
        '<section data-section="contract_requirements">',
        '<h2>Contractual &amp; Supplier Requirements</h2>',
        '<ul class="kv-list">',
        `<li><strong>Contract / Program Reference:</strong> ${htmlCell(section.contractReference)}</li>`,
        `<li><strong>Data Categories Shared:</strong> ${
          section.dataShared.length > 0
            ? escapeHtml(section.dataShared.join(', '))
            : '<span class="muted">None specified</span>'
        }</li>`,
        '</ul>',
      ];
      if (section.contractualRequirements.length > 0) {
        parts.push(
          '<table><thead><tr><th scope="col">Contractual Requirement</th><th scope="col">Status</th><th scope="col">Notes</th></tr></thead><tbody>',
          ...section.contractualRequirements.map(
            (req) =>
              `<tr><td>${htmlCell(req.requirement)}</td><td class="nowrap">${htmlCell(lookupLabel(CONTROL_STATUS_LABELS, req.status))}</td><td>${htmlCell(req.note)}</td></tr>`,
          ),
          '</tbody></table>',
        );
      }
      parts.push('</section>');
      return parts.join('\n');
    }

    case 'control_conformity': {
      const parts: string[] = [
        '<section data-section="control_conformity">',
        '<h2>Control Conformity Table</h2>',
      ];
      if (section.frameworks.length === 0) {
        parts.push(
          '<p class="empty-note">No in-scope compliance frameworks recorded.</p></section>',
        );
        return parts.join('\n');
      }
      for (const fw of section.frameworks) {
        parts.push(
          `<h3>${escapeHtml(fw.frameworkName)} (<code>${escapeHtml(fw.frameworkKey)}</code>)</h3>`,
        );
        if (fw.controls.length === 0) {
          parts.push('<p class="empty-note">No controls defined.</p>');
          continue;
        }
        parts.push(
          '<table><thead><tr><th scope="col">Control ID</th><th scope="col">Control Title</th><th scope="col">Derived Status</th><th scope="col">Override</th><th scope="col">Effective Status</th><th scope="col">Mapped Items</th><th scope="col">Justification</th></tr></thead><tbody>',
          ...fw.controls.map(
            (ctrl) =>
              `<tr><td class="nowrap"><code>${escapeHtml(ctrl.controlId)}</code></td><td>${htmlCell(ctrl.title)}</td><td>${escapeHtml(lookupLabel(CONTROL_STATUS_LABELS, ctrl.derivedStatus))}</td><td>${htmlCell(ctrl.overrideStatus ? lookupLabel(CONTROL_STATUS_LABELS, ctrl.overrideStatus) : null)}</td><td><strong>${escapeHtml(lookupLabel(CONTROL_STATUS_LABELS, ctrl.effectiveStatus))}</strong></td><td>${htmlCell(ctrl.mappedItemKeys.join(', ') || null)}</td><td>${htmlCell(ctrl.overrideJustification)}</td></tr>`,
          ),
          '</tbody></table>',
        );
      }
      parts.push('</section>');
      return parts.join('\n');
    }

    case 'framework_coverage': {
      const parts: string[] = [
        '<section data-section="framework_coverage">',
        '<h2>Compliance Framework Coverage</h2>',
      ];
      if (section.frameworks.length === 0) {
        parts.push('<p class="empty-note">No framework coverage metrics available.</p></section>');
        return parts.join('\n');
      }
      parts.push(
        '<table><thead><tr><th scope="col">Framework</th><th scope="col" class="num">In Scope</th><th scope="col" class="num">Assessed</th><th scope="col" class="num">Met</th><th scope="col" class="num">Partially Met</th><th scope="col" class="num">Not Met</th><th scope="col" class="num">Not Assessed</th><th scope="col" class="num">Not Covered</th><th scope="col" class="num">Coverage</th></tr></thead><tbody>',
        ...section.frameworks.map((fw) => {
          const c = fw.coverage;
          return `<tr><td>${escapeHtml(fw.frameworkName)} (<code>${escapeHtml(fw.frameworkKey)}</code>)</td><td class="num">${c.total}</td><td class="num">${c.assessed}</td><td class="num">${c.byStatus.MET}</td><td class="num">${c.byStatus.PARTIALLY_MET}</td><td class="num">${c.byStatus.NOT_MET}</td><td class="num">${c.byStatus.NOT_ASSESSED}</td><td class="num">${c.byStatus.NOT_COVERED}</td><td class="num"><strong>${c.percent.toFixed(1)}%</strong></td></tr>`;
        }),
        '</tbody></table></section>',
      );
      return parts.join('\n');
    }

    case 'internal_readiness': {
      const items: string[] = [];
      if (section.purpose) {
        items.push(
          `<li><strong>Purpose:</strong> ${escapeHtml(formatAuditPurposeLabel(section.purpose))}</li>`,
        );
      }
      if (section.independenceNote) {
        items.push(
          `<li><strong>Auditor Independence:</strong> ${escapeHtml(section.independenceNote)}</li>`,
        );
      }
      if (section.upcomingExternalAudit) {
        items.push(
          `<li><strong>Target External Audit:</strong> ${escapeHtml(section.upcomingExternalAudit)}</li>`,
        );
      }
      const parts: string[] = [
        '<section data-section="internal_readiness">',
        '<h2>Internal Audit Context &amp; Readiness</h2>',
        items.length > 0 ? `<ul class="kv-list">${items.join('')}</ul>` : '',
      ];
      if (section.isReadinessAudit) {
        parts.push('<h3>External Audit Readiness — Non-Conforming Controls</h3>');
        if (section.nonConformingControls.length === 0) {
          parts.push(
            '<p class="empty-note">All assessed framework controls currently conform.</p>',
          );
        } else {
          parts.push(
            '<table><thead><tr><th scope="col">Framework</th><th scope="col">Control ID</th><th scope="col">Title</th><th scope="col">Current Status</th></tr></thead><tbody>',
            ...section.nonConformingControls.map(
              (ctrl) =>
                `<tr><td class="nowrap"><code>${escapeHtml(ctrl.frameworkKey)}</code></td><td class="nowrap"><code>${escapeHtml(ctrl.controlId)}</code></td><td>${htmlCell(ctrl.title)}</td><td>${escapeHtml(lookupLabel(CONTROL_STATUS_LABELS, ctrl.effectiveStatus))}</td></tr>`,
            ),
            '</tbody></table>',
          );
        }
      }
      parts.push('</section>');
      return parts.join('\n');
    }

    case 'risk_register': {
      const parts: string[] = [
        '<section data-section="risk_register">',
        '<h2>Risk Register &amp; Asset Inventory</h2>',
        '<ul class="kv-list">',
        `<li><strong>Methodology:</strong> ${htmlCell(section.methodology ? formatRiskMethodologyLabel(section.methodology) : null)}</li>`,
        `<li><strong>Risk Appetite Threshold:</strong> ${
          section.riskAppetite !== null
            ? `${section.riskAppetite} / 25`
            : '<span class="muted">—</span>'
        }</li>`,
        '</ul>',
      ];

      if (section.assets.length > 0) {
        parts.push(
          '<h3>Auditee Asset Inventory</h3>',
          '<table><thead><tr><th scope="col">Asset</th><th scope="col">Type</th><th scope="col">Owner</th><th scope="col" class="num">C</th><th scope="col" class="num">I</th><th scope="col" class="num">A</th></tr></thead><tbody>',
          ...section.assets.map(
            (asset) =>
              `<tr><td>${htmlCell(asset.name)}</td><td>${htmlCell(asset.type)}</td><td>${htmlCell(asset.owner)}</td><td class="num">${asset.confidentiality}</td><td class="num">${asset.integrity}</td><td class="num">${asset.availability}</td></tr>`,
          ),
          '</tbody></table>',
        );
      }

      parts.push('<h3>Risk Register Entries</h3>');
      if (section.entries.length === 0) {
        parts.push('<p class="empty-note">No risk entries recorded.</p>');
      } else {
        parts.push(
          '<table><thead><tr><th scope="col">Code</th><th scope="col">Risk Title</th><th scope="col">Assets</th><th scope="col">Threat</th><th scope="col">Vulnerability</th><th scope="col">Inherent</th><th scope="col">Residual</th><th scope="col">Above Appetite</th><th scope="col">Treatment</th><th scope="col">Owner</th><th scope="col">Due Date</th><th scope="col">Status</th></tr></thead><tbody>',
          ...section.entries.map(
            (entry) =>
              `<tr><td class="nowrap"><code>${escapeHtml(entry.code)}</code></td><td>${htmlCell(entry.title)}</td><td>${htmlCell(entry.assetNames.join(', ') || null)}</td><td>${htmlCell(entry.threat)}</td><td>${htmlCell(entry.vulnerability)}</td><td>${riskBadgeHtml(entry.inherentLevel, String(entry.inherentScore))}</td><td>${riskBadgeHtml(entry.residualLevel, String(entry.residualScore))}</td><td>${entry.aboveAppetite ? '<strong>Yes</strong>' : 'No'}</td><td>${htmlCell(entry.treatment ? lookupLabel(RISK_TREATMENT_LABELS, entry.treatment) : null)}</td><td>${htmlCell(entry.ownerName)}</td><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(entry.dueDate))}</td><td class="nowrap">${escapeHtml(lookupLabel(RISK_STATUS_LABELS, entry.status))}</td></tr>`,
          ),
          '</tbody></table>',
        );
      }
      parts.push('</section>');
      return parts.join('\n');
    }

    case 'inherent_vs_residual_matrix': {
      return [
        '<section data-section="inherent_vs_residual_matrix">',
        '<h2>Inherent vs. Residual Risk Matrices</h2>',
        '<h3>Inherent Risk Matrix (5×5)</h3>',
        renderMatrixHtmlTable(section.inherent, 'Inherent Risk Matrix'),
        '<h3>Residual Risk Matrix (5×5)</h3>',
        renderMatrixHtmlTable(section.residual, 'Residual Risk Matrix'),
        '</section>',
      ].join('\n');
    }

    case 'treatment_plan': {
      const parts: string[] = [
        '<section data-section="treatment_plan">',
        '<h2>Risk Treatment Plan</h2>',
      ];
      if (section.riskAppetite !== null) {
        parts.push(`<p>Risk Appetite Threshold: <strong>${section.riskAppetite} / 25</strong></p>`);
      }
      if (section.entries.length === 0) {
        parts.push('<p class="empty-note">No risk treatment entries recorded.</p></section>');
        return parts.join('\n');
      }
      parts.push(
        '<table><thead><tr><th scope="col">Code</th><th scope="col">Risk</th><th scope="col">Residual Risk</th><th scope="col">Above Appetite</th><th scope="col">Treatment</th><th scope="col">Plan / Acceptance</th><th scope="col">Owner</th><th scope="col">Due Date</th><th scope="col">Status</th></tr></thead><tbody>',
        ...section.entries.map((entry) => {
          const acceptedAtLabel =
            formatHumanDateOrDateTime(entry.acceptedAt) ?? entry.acceptedAt ?? null;
          const detailsText =
            entry.treatmentDetails ??
            (entry.acceptedBy
              ? `Accepted by ${entry.acceptedBy}${acceptedAtLabel ? ` (${acceptedAtLabel})` : ''}`
              : null);
          return `<tr><td class="nowrap"><code>${escapeHtml(entry.code)}</code></td><td>${htmlCell(entry.title)}</td><td>${riskBadgeHtml(entry.residualLevel, String(entry.residualScore))}</td><td>${entry.aboveAppetite ? '<strong>Yes</strong>' : 'No'}</td><td>${htmlCell(entry.treatment ? lookupLabel(RISK_TREATMENT_LABELS, entry.treatment) : null)}</td><td>${htmlCell(detailsText)}</td><td>${htmlCell(entry.ownerName)}</td><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(entry.dueDate))}</td><td class="nowrap">${escapeHtml(lookupLabel(RISK_STATUS_LABELS, entry.status))}</td></tr>`;
        }),
        '</tbody></table></section>',
      );
      return parts.join('\n');
    }

    case 'retest_results': {
      const parts: string[] = [
        '<section data-section="retest_results">',
        '<h2>Re-test Results</h2>',
      ];
      if (section.sourceAuditTitle) {
        parts.push(
          `<p class="section-lead"><strong>Original Audit:</strong> ${escapeHtml(section.sourceAuditTitle)}</p>`,
        );
      }
      parts.push(
        `<p class="section-lead">Total findings re-tested: <strong>${section.totals.total}</strong> — <strong>Fixed:</strong> ${section.totals.FIXED} · <strong>Partially Fixed:</strong> ${section.totals.PARTIALLY_FIXED} · <strong>Not Fixed:</strong> ${section.totals.NOT_FIXED} · <strong>Not Tested:</strong> ${section.totals.NOT_TESTED} · <strong>Pending:</strong> ${section.totals.PENDING}</p>`,
      );
      if (section.items.length === 0) {
        parts.push('<p class="empty-note">No re-test items recorded.</p></section>');
        return parts.join('\n');
      }
      parts.push(
        '<table><thead><tr><th scope="col" class="nowrap">Code</th><th scope="col">Title</th><th scope="col">Original Risk</th><th scope="col" class="nowrap">Result</th><th scope="col">Notes</th><th scope="col" class="nowrap">Date</th></tr></thead><tbody>',
        ...section.items.map(
          (item) =>
            `<tr><td class="nowrap"><code>${escapeHtml(item.code)}</code></td><td>${htmlCell(item.title)}</td><td>${riskBadgeHtml(item.originalRiskLevel, `${item.originalRiskScore}: ${item.originalLikelihood}×${item.originalImpact}`)}</td><td class="nowrap"><strong>${escapeHtml(lookupLabel(RETEST_OUTCOME_LABELS, item.outcome))}</strong></td><td>${htmlCell(item.notes)}</td><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(item.testedAt))}</td></tr>`,
        ),
        '</tbody></table></section>',
      );
      return parts.join('\n');
    }

    case 'engagement_overview': {
      const startLabel = formatHumanDateOrDateTime(section.windowStart);
      const endLabel = formatHumanDateOrDateTime(section.windowEnd);
      const signedDateLabel = formatHumanDateOrDateTime(section.signedDate);
      const items: string[] = [
        `<li><strong>In Scope:</strong> ${
          section.inScope.length > 0
            ? section.inScope.map((entry) => `<code>${escapeHtml(entry)}</code>`).join('; ')
            : '<span class="muted">None recorded</span>'
        }</li>`,
        `<li><strong>Out of Scope:</strong> ${
          section.outOfScope.length > 0
            ? section.outOfScope.map((entry) => `<code>${escapeHtml(entry)}</code>`).join('; ')
            : '<span class="muted">None recorded</span>'
        }</li>`,
        `<li><strong>Testing Dates:</strong> ${
          startLabel || endLabel
            ? `${escapeHtml(startLabel ?? '—')} to ${escapeHtml(endLabel ?? '—')}`
            : '<span class="muted">Not specified</span>'
        }</li>`,
        `<li><strong>Testing Approach:</strong> ${escapeHtml(formatTestApproachLabel(section.testApproach))}</li>`,
      ];
      if (section.testingWindows) {
        items.push(
          `<li><strong>Testing Windows:</strong> ${escapeHtml(section.testingWindows)}</li>`,
        );
      }
      items.push(
        `<li><strong>Allowed Techniques:</strong> ${
          section.allowedTechniques.length > 0
            ? escapeHtml(section.allowedTechniques.join('; '))
            : '<span class="muted">None recorded</span>'
        }</li>`,
        `<li><strong>Forbidden Techniques:</strong> ${
          section.forbiddenTechniques.length > 0
            ? escapeHtml(section.forbiddenTechniques.join('; '))
            : '<span class="muted">None specified</span>'
        }</li>`,
        `<li><strong>Authorized Source IPs:</strong> ${
          section.sourceIps.length > 0
            ? section.sourceIps.map((ip) => `<code>${escapeHtml(ip)}</code>`).join(', ')
            : '<span class="muted">None specified</span>'
        }</li>`,
      );
      const automatedScanning = describeAutomatedScanning(section.automatedScanning);
      if (automatedScanning === null) {
        items.push(
          `<li><strong>Automated Scanning:</strong> ${escapeHtml(AUTOMATED_SCANNING_NOT_PERMITTED_TEXT)}</li>`,
        );
      } else {
        const kindsHtml = automatedScanning.kinds
          .map((kind) =>
            kind.description.length > 0
              ? `${escapeHtml(kind.label)} — ${escapeHtml(kind.description)}`
              : escapeHtml(kind.label),
          )
          .join('; ');
        items.push(
          `<li><strong>Automated Scanning:</strong><ul>` +
            `<li><strong>Permitted Scans:</strong> ${kindsHtml}</li>` +
            `<li><strong>Maximum Request Rate:</strong> ${escapeHtml(automatedScanning.rateText)}</li>` +
            `<li><strong>Permitted Hours:</strong> ${escapeHtml(automatedScanning.hoursText)}</li>` +
            `</ul></li>`,
        );
      }
      items.push(
        `<li><strong>Data Handling &amp; Destruction:</strong> ${
          section.dataHandling
            ? escapeHtml(section.dataHandling)
            : '<span class="muted">Not recorded</span>'
        }</li>`,
      );
      if (section.thirdPartyPermission) {
        items.push(
          `<li><strong>Third-Party Permission:</strong> ${escapeHtml(section.thirdPartyPermission)}</li>`,
        );
      }
      if (section.stopConditions) {
        items.push(
          `<li><strong>Stop Conditions:</strong> ${escapeHtml(section.stopConditions)}</li>`,
        );
      }
      items.push(
        `<li><strong>Rules of Engagement Sign-Off:</strong> ${
          section.signedBy
            ? `${escapeHtml(section.signedBy)}${signedDateLabel ? ` (${escapeHtml(signedDateLabel)})` : ''}`
            : '<span class="muted">Unsigned</span>'
        }</li>`,
      );
      return `<section data-section="engagement_overview"><h2>Engagement Scope &amp; Rules of Engagement</h2><ul class="kv-list">${items.join('')}</ul></section>`;
    }

    case 'attack_narrative': {
      const parts: string[] = [
        '<section data-section="attack_narrative">',
        '<h2>Penetration Test Attack Narrative</h2>',
      ];
      if (section.testApproach) {
        parts.push(
          `<p class="section-lead"><strong>Testing Approach:</strong> ${escapeHtml(formatTestApproachLabel(section.testApproach))}</p>`,
        );
      }
      if (section.steps.length === 0) {
        parts.push('<p class="empty-note">No attack narrative steps recorded.</p></section>');
        return parts.join('\n');
      }
      parts.push(
        '<ol class="narrative-list">',
        ...section.steps.map((step) => {
          const findingCodes = step.findingCodes ?? [];
          const evidenceLabels = resolveAttackStepEvidenceLabels(step, evidenceFileNameById);
          const formattedAt = formatHumanDateOrDateTime(step.at);
          const atPrefix = formattedAt ? `<strong>${escapeHtml(formattedAt)}</strong> — ` : '';
          const badges: string[] = [];
          if (findingCodes.length > 0) {
            badges.push(
              `Linked findings: ${findingCodes
                .map((code) => `<span class="badge badge-neutral">${escapeHtml(code)}</span>`)
                .join(' ')}`,
            );
          }
          if (evidenceLabels.length > 0) {
            badges.push(
              `Evidence: ${evidenceLabels.map((label) => `<code>${escapeHtml(label)}</code>`).join(', ')}`,
            );
          }
          const refHtml =
            badges.length > 0 ? ` <span class="muted">(${badges.join('; ')})</span>` : '';
          return `<li>${atPrefix}${escapeHtml(step.description)}${refHtml}</li>`;
        }),
        '</ol></section>',
      );
      return parts.join('\n');
    }

    case 'finding_details': {
      const parts: string[] = [
        '<section data-section="finding_details">',
        '<h2>Finding Details</h2>',
      ];
      const findings = section.findings ?? [];
      if (findings.length === 0) {
        parts.push('<p class="empty-note">No reportable findings recorded.</p></section>');
        return parts.join('\n');
      }
      for (const f of findings) {
        const metaParts: string[] = [
          riskBadgeHtml(f.riskLevel, `Score ${f.riskScore}: ${f.likelihood}×${f.impact}`),
          `<span class="badge badge-neutral">${escapeHtml(lookupLabel(FINDING_STATUS_LABELS, f.status))}</span>`,
        ];
        if (f.classification) {
          metaParts.push(
            `<span class="badge badge-neutral">${escapeHtml(lookupLabel(CLASSIFICATION_LABELS, f.classification))}</span>`,
          );
        }
        if (f.cvssScore !== null || f.cvssVector) {
          const sevLabel = f.cvssSeverity
            ? ` ${lookupLabel(CVSS_SEVERITY_LABELS, f.cvssSeverity)}`
            : '';
          const scoreLabel =
            f.cvssScore !== null ? `${f.cvssScore.toFixed(1)}${sevLabel}` : 'Recorded';
          const vecHtml = f.cvssVector ? ` (<code>${escapeHtml(f.cvssVector)}</code>)` : '';
          metaParts.push(
            `<span><strong>CVSS 4.0:</strong> ${escapeHtml(scoreLabel)}${vecHtml}</span>`,
          );
        }
        if (f.cweId) {
          metaParts.push(`<span><strong>CWE:</strong> <code>${escapeHtml(f.cweId)}</code></span>`);
        }
        metaParts.push(`<span><strong>Area:</strong> <code>${escapeHtml(f.areaKey)}</code></span>`);
        const linkedKeys = f.linkedItemKeys ?? [];
        if (linkedKeys.length > 0) {
          metaParts.push(
            `<span><strong>Checks:</strong> ${linkedKeys
              .map((k) => `<code>${escapeHtml(k)}</code>`)
              .join(', ')}</span>`,
          );
        }

        const locations = f.affectedLocations ?? [];
        const headerDetails: string[] = [];
        if (f.affectedAsset) {
          headerDetails.push(
            `<p><strong>Affected Asset:</strong> <code>${escapeHtml(f.affectedAsset)}</code></p>`,
          );
        }
        if (locations.length > 0) {
          headerDetails.push(
            '<h4>Affected Locations</h4>',
            '<ul>',
            ...locations.map((loc) => {
              const prefix = loc.method ? `${loc.method} ` : '';
              const paramHtml = loc.parameter
                ? ` <span class="muted">(parameter: <code>${escapeHtml(loc.parameter)}</code>)</span>`
                : '';
              return `<li><code>${escapeHtml(`${prefix}${loc.url}`)}</code>${paramHtml}</li>`;
            }),
            '</ul>',
          );
        }

        parts.push(
          '<article class="finding-detail">',
          '<div class="finding-detail-header">',
          `<h3>${escapeHtml(f.code)}: ${escapeHtml(f.title)}</h3>`,
          `<div class="finding-meta">${metaParts.join(' ')}</div>`,
          ...headerDetails,
          '</div>',
          '<h4>Description</h4>',
          ...splitRichParagraphs(f.description).map(
            (p) => `<p class="multiline-para">${escapeHtml(p)}</p>`,
          ),
        );

        if (f.stepsToReproduce) {
          parts.push(
            '<h4>Steps to Reproduce</h4>',
            `<pre class="proof-block">${escapeHtml(f.stepsToReproduce)}</pre>`,
          );
        }
        if (f.proofRequest) {
          parts.push(
            '<h4>HTTP Request Proof</h4>',
            `<pre class="proof-block">${escapeHtml(f.proofRequest)}</pre>`,
          );
        }
        if (f.proofResponse) {
          parts.push(
            '<h4>HTTP Response Proof</h4>',
            `<pre class="proof-block">${escapeHtml(f.proofResponse)}</pre>`,
          );
        }

        const evidenceNames = f.evidenceFileNames ?? [];
        if (evidenceNames.length > 0) {
          parts.push(
            '<h4>Supporting Evidence Files</h4>',
            '<ul>',
            ...evidenceNames.map((name) => `<li><code>${escapeHtml(name)}</code></li>`),
            '</ul>',
          );
        }

        const remediationParagraphs = splitRichParagraphs(f.remediation);
        parts.push(
          '<h4>Remediation</h4>',
          ...(remediationParagraphs.length > 0
            ? remediationParagraphs.map((p) => `<p class="multiline-para">${escapeHtml(p)}</p>`)
            : ['<p class="empty-note">No remediation guidance recorded.</p>']),
        );

        const refs = f.references ?? [];
        if (refs.length > 0) {
          parts.push(
            '<h4>References</h4>',
            '<ul>',
            ...refs.map((ref) => `<li>${escapeHtml(ref)}</li>`),
            '</ul>',
          );
        }

        parts.push('</article>');
      }
      parts.push('</section>');
      return parts.join('\n');
    }

    case 'social_engineering_results': {
      const parts: string[] = [
        '<section data-section="social_engineering_results">',
        '<h2>Social Engineering Campaign Results (Aggregate Only)</h2>',
      ];
      if (section.campaigns.length === 0) {
        parts.push('<p class="empty-note">No social engineering campaigns recorded.</p>');
      } else {
        parts.push(
          '<table class="se-table"><thead><tr><th scope="col">Campaign</th><th scope="col">Window</th><th scope="col" class="num">Population</th><th scope="col" class="num">Sent</th><th scope="col" class="num">Delivered</th><th scope="col" class="num">Opened</th><th scope="col" class="num">Clicked</th><th scope="col" class="num">Submitted</th><th scope="col" class="num">Reported</th><th scope="col" class="num">First Report</th></tr></thead><tbody>',
          ...section.campaigns.map((camp) => {
            const startLabel = formatHumanDateOrDateTime(camp.startAt);
            const endLabel = formatHumanDateOrDateTime(camp.endAt);
            const windowLabel =
              startLabel || endLabel ? `${startLabel ?? '—'} → ${endLabel ?? '—'}` : null;
            const firstReportLabel =
              camp.metrics.minutesToFirstReport !== null
                ? `${camp.metrics.minutesToFirstReport} min`
                : null;
            return `<tr><td>${escapeHtml(lookupLabel(SE_CAMPAIGN_TYPE_LABELS, camp.type))}</td><td>${htmlCell(windowLabel)}</td><td class="num">${camp.populationSize}</td><td class="num">${camp.metrics.sent}</td><td class="num">${camp.metrics.delivered} (${escapeHtml(formatRatePercent(camp.rates.deliveryRate))})</td><td class="num">${camp.metrics.opened} (${escapeHtml(formatRatePercent(camp.rates.openRate))})</td><td class="num">${camp.metrics.clicked} (${escapeHtml(formatRatePercent(camp.rates.clickRate))})</td><td class="num">${camp.metrics.submitted} (${escapeHtml(formatRatePercent(camp.rates.submitRate))})</td><td class="num">${camp.metrics.reported} (${escapeHtml(formatRatePercent(camp.rates.reportRate))})</td><td class="num">${htmlCell(firstReportLabel)}</td></tr>`;
          }),
          '</tbody></table>',
        );
      }
      parts.push(`<p class="footnote">${escapeHtml(section.footnote)}</p></section>`);
      return parts.join('\n');
    }

    case 'area_checklists': {
      return renderChecklistsHtml({
        overallProgress: section.overallProgress,
        templates: section.templates,
        customItems: section.customItems,
      });
    }

    case 'scan_coverage': {
      return [
        '<section data-section="scan_coverage">',
        '<h2>Configuration Baselines &amp; Tool Coverage</h2>',
        '<ul class="kv-list">',
        `<li><strong>Configuration Baselines:</strong> ${
          section.baselines.length > 0
            ? escapeHtml(section.baselines.join(', '))
            : '<span class="muted">None specified</span>'
        }</li>`,
        `<li><strong>Assessment Tools Used:</strong> ${
          section.toolsUsed.length > 0
            ? escapeHtml(section.toolsUsed.join(', '))
            : '<span class="muted">None specified</span>'
        }</li>`,
        ...(section.notes
          ? [`<li><strong>Coverage Notes:</strong> ${escapeHtml(section.notes)}</li>`]
          : []),
        '</ul></section>',
      ].join('\n');
    }

    case 'corrective_action_plan': {
      const parts: string[] = [
        '<section data-section="corrective_action_plan">',
        '<h2>Supplier Corrective Action Plans (CAP)</h2>',
      ];
      if (section.deadlineDays !== null) {
        parts.push(
          `<p>CAP Submission Window: <strong>${section.deadlineDays} days from report publication</strong></p>`,
        );
      }
      if (section.plans.length === 0) {
        parts.push('<p class="empty-note">No corrective action plans submitted.</p></section>');
        return parts.join('\n');
      }
      parts.push(
        '<table><thead><tr><th scope="col">Finding</th><th scope="col">Planned Action</th><th scope="col">Responsible Owner</th><th scope="col" class="nowrap">Target Date</th><th scope="col" class="nowrap">Decision</th><th scope="col">Review Comment</th></tr></thead><tbody>',
        ...section.plans.map(
          (plan) =>
            `<tr><td><code>${escapeHtml(plan.findingCode)}</code> ${htmlCell(plan.findingTitle)}</td><td>${htmlCell(plan.plannedAction)}</td><td>${htmlCell(plan.ownerName)}</td><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(plan.targetDate))}</td><td class="nowrap"><strong>${escapeHtml(lookupLabel(CAP_DECISION_LABELS, plan.decision))}</strong></td><td>${htmlCell(plan.decisionComment ?? plan.comment)}</td></tr>`,
        ),
        '</tbody></table></section>',
      );
      return parts.join('\n');
    }

    case 'evidence_request_status': {
      const parts: string[] = [
        '<section data-section="evidence_request_status">',
        '<h2>Client Evidence Request Status</h2>',
        `<p>Summary: <strong>${section.summary.total}</strong> total (<strong>${section.summary.accepted}</strong> accepted, <strong>${section.summary.provided}</strong> provided, <strong>${section.summary.requested}</strong> pending, <strong>${section.summary.rejected}</strong> rejected)</p>`,
      ];
      if (section.requests.length === 0) {
        parts.push('<p class="empty-note">No evidence requests recorded.</p></section>');
        return parts.join('\n');
      }
      parts.push(
        '<table><thead><tr><th scope="col">Evidence Request</th><th scope="col">Mapped Controls</th><th scope="col">Requested From</th><th scope="col" class="nowrap">Due Date</th><th scope="col" class="nowrap">Status</th></tr></thead><tbody>',
        ...section.requests.map(
          (req) =>
            `<tr><td>${htmlCell(req.title)}</td><td>${htmlCell(req.controlRefs.join(', ') || null)}</td><td>${htmlCell(req.requestedFrom)}</td><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(req.dueDate))}</td><td class="nowrap">${escapeHtml(lookupLabel(EVIDENCE_REQUEST_STATUS_LABELS, req.status))}</td></tr>`,
        ),
        '</tbody></table></section>',
      );
      return parts.join('\n');
    }

    default: {
      const exhaustive: never = section;
      throw new RangeError(`Unhandled report section: ${JSON.stringify(exhaustive)}`);
    }
  }
}

/**
 * Renders an immutable `ReportModel` into a standalone, print-ready HTML document (`SPEC FR-60`,
 * `FR-61`, `FR-102`, `PLAN 6.2`) with embedded `@media print` / `@page` CSS, zero external assets
 * or scripts, and strict HTML entity escaping on all dynamic strings.
 */
export function toHtml(model: ReportModel, options?: ToHtmlOptions): string {
  const nonceAttr =
    options?.cspNonce && options.cspNonce.trim().length > 0
      ? ` nonce="${escapeHtml(options.cspNonce.trim())}"`
      : '';

  const displayTitle = formatDisplayReportTitle(model.title);

  // Cover fields
  const coverFields: Array<{ readonly label: string; readonly valueHtml: string }> = [
    { label: 'Organization', valueHtml: escapeHtml(model.cover.organizationName) },
    { label: 'Audit ID', valueHtml: `<code>${escapeHtml(model.cover.auditId)}</code>` },
    {
      label: 'Audit Party',
      valueHtml: escapeHtml(lookupLabel(PARTY_LABELS, model.cover.party)),
    },
    {
      label: 'Objectives',
      valueHtml: model.cover.objectives
        .map(
          (obj, idx) =>
            `${escapeHtml(lookupLabel(OBJECTIVE_LABELS, obj))}${idx === 0 ? ' <em>(Primary)</em>' : ''}`,
        )
        .join(', '),
    },
    { label: 'Auditee', valueHtml: escapeHtml(model.cover.auditee.name) },
    {
      label: 'Targets',
      valueHtml: model.cover.targets
        .map(
          (t) =>
            `${escapeHtml(t.name)} (${escapeHtml(lookupLabel(TARGET_TYPE_LABELS, t.type))}${t.environment ? `, ${escapeHtml(t.environment)}` : ''})`,
        )
        .join('; '),
    },
    { label: 'Report Audience', valueHtml: escapeHtml(model.cover.reportAudience) },
  ];

  if (model.cover.leadAuditor) {
    coverFields.push({ label: 'Lead Auditor', valueHtml: escapeHtml(model.cover.leadAuditor) });
  }
  if (model.cover.auditors.length > 0) {
    coverFields.push({
      label: 'Audit Team',
      valueHtml: escapeHtml(model.cover.auditors.join(', ')),
    });
  }
  if (model.cover.assessor) {
    const assessorParts = [
      model.cover.assessor.firm,
      ...(model.cover.assessor.accreditation
        ? [formatAccreditationLabel(model.cover.assessor.accreditation)]
        : []),
      ...(model.cover.assessor.engagementType
        ? [formatEngagementTypeLabel(model.cover.assessor.engagementType)]
        : []),
    ];
    coverFields.push({
      label: 'Independent Assessor',
      valueHtml: escapeHtml(assessorParts.join(' · ')),
    });
  }
  if (model.cover.periodUnderReview) {
    const startLabel =
      formatHumanDateOrDateTime(model.cover.periodUnderReview.start) ??
      model.cover.periodUnderReview.start;
    const endLabel =
      formatHumanDateOrDateTime(model.cover.periodUnderReview.end) ??
      model.cover.periodUnderReview.end;
    coverFields.push({
      label: 'Period Under Review',
      valueHtml: `${escapeHtml(startLabel)} to ${escapeHtml(endLabel)}`,
    });
  }
  if (model.cover.contractReference) {
    coverFields.push({
      label: 'Contract / Program Reference',
      valueHtml: escapeHtml(model.cover.contractReference),
    });
  }
  const publishedAtLabel = formatHumanDateOrDateTime(model.cover.publishedAt);
  coverFields.push({
    label: 'Publication Timestamp',
    valueHtml: publishedAtLabel
      ? escapeHtml(publishedAtLabel)
      : '<span class="muted">Draft Preview</span>',
  });

  // Profile sections in canonical FR-102 order, guaranteeing checklists appear once
  const evidenceFileNameById = new Map<string, string>(
    (model.appendix?.evidenceIndex ?? []).map((ev) => [ev.id, ev.fileName] as const),
  );
  const sectionBlocks: string[] = [];
  const hasAreaChecklistsSection = model.sections.some((s) => s.key === 'area_checklists');
  const hasFindingDetailsSection = model.sections.some((s) => s.key === 'finding_details');
  const checklistsRank = REPORT_SECTION_ORDER.indexOf('area_checklists');
  let checklistsInserted = hasAreaChecklistsSection;

  for (const section of model.sections) {
    const rank = REPORT_SECTION_ORDER.indexOf(section.key);
    if (!checklistsInserted && rank > checklistsRank) {
      sectionBlocks.push(renderChecklistsHtml(model.checklists));
      checklistsInserted = true;
    }
    sectionBlocks.push(renderProfileSectionHtml(section, evidenceFileNameById));
  }
  if (!checklistsInserted) {
    sectionBlocks.push(renderChecklistsHtml(model.checklists));
  }

  // Executive Summary (`summaryPosition === 'FIRST'`) or Audit Summary
  const summaryFirst = model.summaryPosition === 'FIRST';
  const showClassification =
    model.cover.findingScheme === 'CONFORMITY' ||
    model.summary.findings.some((f) => f.classification !== null);

  const totalsHtmlParagraph = `<p>Total reportable findings: <strong>${model.summary.totalFindings}</strong> (<strong>${model.summary.openFindings}</strong> open) — ${RiskLevelValues.map(
    (lvl) =>
      `${riskBadgeHtml(lvl, `${model.summary.countsByRiskLevel[lvl]} total / ${model.summary.openCountsByRiskLevel[lvl]} open`)}`,
  ).join(' ')}</p>`;

  const overviewHtmlParagraphs: string[] = [];
  // FR-82 / FR-114: reviewed narrative overview (older snapshots have no `overview` key).
  if (model.summary.overview) {
    if (summaryFirst) {
      for (const paragraph of splitRichParagraphs(model.summary.overview)) {
        overviewHtmlParagraphs.push(
          `<p class="summary-overview multiline-para">${escapeHtml(paragraph)}</p>`,
        );
      }
    } else {
      for (const paragraph of model.summary.overview.split(/\n\s*\n/)) {
        const text = paragraph.trim();
        if (text.length > 0) {
          overviewHtmlParagraphs.push(`<p class="summary-overview">${escapeHtml(text)}</p>`);
        }
      }
    }
  }

  const summaryHtmlParts: string[] = [
    `<section id="${summaryFirst ? 'executive-summary' : 'audit-summary'}">`,
    `<h2>${summaryFirst ? 'Executive Summary' : 'Audit Summary'}</h2>`,
    ...(summaryFirst
      ? [...overviewHtmlParagraphs, totalsHtmlParagraph]
      : [totalsHtmlParagraph, ...overviewHtmlParagraphs]),
  ];

  summaryHtmlParts.push('<h3>Most Critical Vulnerabilities</h3>');

  if (model.summary.topFindings.length === 0) {
    summaryHtmlParts.push('<p class="empty-note">No reportable findings recorded.</p>');
  } else {
    summaryHtmlParts.push(
      '<ul>',
      ...model.summary.topFindings.map((finding) => {
        const clsText = finding.classification
          ? ` · ${escapeHtml(lookupLabel(CLASSIFICATION_LABELS, finding.classification))}`
          : '';
        return `<li><strong>${escapeHtml(finding.code)} — ${escapeHtml(finding.title)}</strong> ${riskBadgeHtml(finding.riskLevel, `${finding.riskScore}: ${finding.likelihood}×${finding.impact}`)}${clsText} <span class="badge badge-neutral">${escapeHtml(lookupLabel(FINDING_STATUS_LABELS, finding.status))}</span>: ${escapeHtml(finding.description)}</li>`;
      }),
      '</ul>',
    );
  }

  summaryHtmlParts.push('<h3>Key Recommendations</h3>');
  if (model.summary.keyRecommendations.length === 0) {
    summaryHtmlParts.push('<p class="empty-note">No remediation recommendations recorded.</p>');
  } else {
    summaryHtmlParts.push(
      '<ol class="recommendation-list">',
      ...model.summary.keyRecommendations.map((rec, idx) => {
        const codes = resolveKeyRecommendationFindingCodes(model.summary, idx, rec);
        const paragraphs = splitRichParagraphs(rec);
        const effectiveParagraphs = paragraphs.length > 0 ? paragraphs : [rec];
        const codePrefixHtml =
          codes.length > 0 ? `<strong>${escapeHtml(codes.join(', '))}:</strong> ` : '';
        const paragraphsHtml = effectiveParagraphs
          .map(
            (paragraph, pIdx) =>
              `<p class="multiline-para">${pIdx === 0 ? codePrefixHtml : ''}${escapeHtml(paragraph)}</p>`,
          )
          .join('');
        return `<li>${paragraphsHtml}</li>`;
      }),
      '</ol>',
    );
  }

  summaryHtmlParts.push(
    '<h3>Risk Assessment Matrix (Open Findings, 5×5)</h3>',
    renderMatrixHtmlTable(model.summary.riskMatrix, 'Open Findings Risk Assessment Matrix'),
    '<h3>Findings Register</h3>',
  );

  if (model.summary.findings.length === 0) {
    summaryHtmlParts.push('<p class="empty-note">No findings recorded.</p>');
  } else {
    summaryHtmlParts.push(
      `<table><thead><tr><th scope="col" class="nowrap">Code</th><th scope="col">Title</th><th scope="col" class="nowrap">Area</th><th scope="col">Risk (L×I)</th>${
        showClassification ? '<th scope="col">Classification</th>' : ''
      }<th scope="col" class="nowrap">CVSS 4.0</th><th scope="col" class="nowrap">Status</th><th scope="col" class="nowrap">Linked Items</th></tr></thead><tbody>`,
      ...model.summary.findings.map((f) => {
        const cvssText = hasFindingDetailsSection
          ? f.cvssScore !== null
            ? f.cvssScore.toFixed(1)
            : null
          : f.cvssScore !== null
            ? `${f.cvssScore.toFixed(1)}${f.cvssVector ? ` (${f.cvssVector})` : ''}`
            : f.cvssVector;
        return `<tr><td class="nowrap"><code>${escapeHtml(f.code)}</code></td><td>${htmlCell(f.title)}</td><td class="nowrap"><code>${escapeHtml(f.areaKey)}</code></td><td>${riskBadgeHtml(f.riskLevel, `${f.riskScore}: ${f.likelihood}×${f.impact}`)}</td>${
          showClassification
            ? `<td>${htmlCell(f.classification ? lookupLabel(CLASSIFICATION_LABELS, f.classification) : null)}</td>`
            : ''
        }<td class="${hasFindingDetailsSection ? 'nowrap' : 'wrap-anywhere'}">${htmlCell(cvssText)}</td><td class="nowrap">${escapeHtml(lookupLabel(FINDING_STATUS_LABELS, f.status))}</td><td${f.linkedItemKeys.length <= 1 ? ' class="nowrap"' : ''}>${htmlCell(f.linkedItemKeys.join(', ') || null)}</td></tr>`;
      }),
      '</tbody></table>',
    );
  }
  summaryHtmlParts.push('</section>');

  // Next Steps
  const nextStepsHtmlParts: string[] = [
    '<section id="next-steps">',
    '<h2>Next Steps</h2>',
    '<h3>Remediation Action Plan</h3>',
  ];
  if (model.nextSteps.actions.length === 0) {
    nextStepsHtmlParts.push('<p class="empty-note">No remediation actions recorded.</p>');
  } else {
    nextStepsHtmlParts.push(
      '<table class="actions-table"><thead><tr><th scope="col" class="col-action">Action</th><th scope="col" class="col-findings">Linked Findings</th><th scope="col" class="col-owner">Responsible Party</th><th scope="col" class="nowrap">Timeline (Due Date)</th><th scope="col" class="col-resources">Required Resources</th><th scope="col" class="nowrap">Status</th></tr></thead><tbody>',
      ...model.nextSteps.actions.map((act) => {
        const descParagraphs = splitRichParagraphs(act.description);
        const actionHtml =
          descParagraphs.length > 0
            ? `<div class="action-title"><strong>${escapeHtml(act.title)}</strong></div>${descParagraphs
                .map((p) => `<p class="action-desc multiline-para">${escapeHtml(p)}</p>`)
                .join('')}`
            : `<div class="action-title"><strong>${escapeHtml(act.title)}</strong></div>`;
        const linkedFindingsHtml =
          act.linkedFindingCodes.length > 0
            ? act.linkedFindingCodes
                .map((code) => `<span class="nowrap">${escapeHtml(code)}</span>`)
                .join(', ')
            : '<span class="muted">—</span>';
        return `<tr><td class="col-action">${actionHtml}</td><td class="col-findings">${linkedFindingsHtml}</td><td class="col-owner">${htmlCell(act.owner ?? 'Unassigned')}</td><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(act.dueDate))}</td><td class="col-resources">${htmlCell(act.resources)}</td><td class="nowrap">${escapeHtml(lookupLabel(ACTION_STATUS_LABELS, act.status))}</td></tr>`;
      }),
      '</tbody></table>',
    );
  }

  nextStepsHtmlParts.push('<h3>Follow-Up Audit Schedule</h3>');
  if (model.nextSteps.followUps.length === 0) {
    nextStepsHtmlParts.push('<p class="empty-note">No follow-up audits scheduled.</p>');
  } else {
    nextStepsHtmlParts.push(
      '<table><thead><tr><th scope="col">Follow-Up Type</th><th scope="col" class="nowrap">Proposed Date</th><th scope="col">Targets</th></tr></thead><tbody>',
      ...model.nextSteps.followUps.map((fu) => {
        const targetLabels = resolveFollowUpTargetLabels(fu);
        return `<tr><td>${escapeHtml(lookupLabel(SCHEDULED_AUDIT_KIND_LABELS, fu.kind))}</td><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(fu.dueDate))}</td><td>${htmlCell(targetLabels.join(', ') || null)}</td></tr>`;
      }),
      '</tbody></table>',
    );
  }
  nextStepsHtmlParts.push('</section>');

  // Appendix
  const appendixWindowStart = formatHumanDateOrDateTime(model.appendix.scope.windowStart);
  const appendixWindowEnd = formatHumanDateOrDateTime(model.appendix.scope.windowEnd);
  const appendixHtmlParts: string[] = [
    '<section id="appendix">',
    '<h2>Appendix</h2>',
    '<h3>Scope &amp; Testing Window</h3>',
    '<ul class="kv-list">',
    `<li><strong>In Scope:</strong> ${
      model.appendix.scope.inScope.length > 0
        ? escapeHtml(model.appendix.scope.inScope.join('; '))
        : '<span class="muted">None recorded</span>'
    }</li>`,
    `<li><strong>Out of Scope:</strong> ${
      model.appendix.scope.outOfScope.length > 0
        ? escapeHtml(model.appendix.scope.outOfScope.join('; '))
        : '<span class="muted">None recorded</span>'
    }</li>`,
    `<li><strong>Testing Window:</strong> ${
      appendixWindowStart || appendixWindowEnd
        ? `${escapeHtml(appendixWindowStart ?? '—')} to ${escapeHtml(appendixWindowEnd ?? '—')}`
        : '<span class="muted">Not specified</span>'
    }</li>`,
    '</ul>',
    '<h3>Engagement Authorization</h3>',
  ];

  if (!model.appendix.authorization) {
    appendixHtmlParts.push('<p class="empty-note">No authorization record attached.</p>');
  } else {
    const authDateLabel =
      formatHumanDateOrDateTime(model.appendix.authorization.date) ??
      model.appendix.authorization.date;
    const docStatus = model.appendix.authorization.hasSignedDocument
      ? model.appendix.authorization.documentEvidenceId
        ? `On file (<code>${escapeHtml(model.appendix.authorization.documentEvidenceId)}</code>)`
        : 'On file (internal archive)'
      : '<span class="muted">Not attached</span>';
    appendixHtmlParts.push(
      '<ul class="kv-list">',
      `<li><strong>Authorized By:</strong> ${escapeHtml(model.appendix.authorization.name)} (${escapeHtml(model.appendix.authorization.role)})</li>`,
      `<li><strong>Authorization Date:</strong> ${escapeHtml(authDateLabel)}</li>`,
      `<li><strong>Signed Authorization Document:</strong> ${docStatus}</li>`,
      '</ul>',
    );
  }

  appendixHtmlParts.push(
    '<h3>Methodology, Tools &amp; Templates</h3>',
    '<ul class="kv-list">',
    `<li><strong>Methodology:</strong> ${
      model.appendix.methodology
        ? escapeHtml(formatRiskMethodologyLabel(model.appendix.methodology))
        : 'Template-driven structured security assessment'
    }</li>`,
    `<li><strong>Tools Used:</strong> ${
      model.appendix.toolsUsed.length > 0
        ? escapeHtml(model.appendix.toolsUsed.join(', '))
        : '<span class="muted">None listed</span>'
    }</li>`,
    `<li><strong>Templates Used:</strong> ${
      model.appendix.templatesUsed.length > 0
        ? model.appendix.templatesUsed
            .map((t) => `${escapeHtml(t.name)} (<code>${escapeHtml(t.key)}</code> v${t.version})`)
            .join(', ')
        : '<span class="muted">None</span>'
    }</li>`,
    '</ul>',
    '<h3>Evidence Index</h3>',
  );

  if (model.appendix.evidenceIndex.length === 0) {
    appendixHtmlParts.push(
      '<p class="empty-note">No public evidence files indexed in this report.</p>',
    );
  } else {
    appendixHtmlParts.push(
      '<table><thead><tr><th scope="col">Evidence ID</th><th scope="col">File Name</th><th scope="col">Content Type</th><th scope="col" class="num">Size</th><th scope="col">SHA-256</th><th scope="col">Linked Item / Finding</th><th scope="col" class="nowrap">Uploaded</th></tr></thead><tbody>',
      ...model.appendix.evidenceIndex.map((ev) => {
        const linkRef =
          [ev.linkedItemKey, ev.linkedFindingCode]
            .filter((v): v is string => v !== null)
            .join(', ') || null;
        return `<tr><td><code>${escapeHtml(ev.id)}</code></td><td>${htmlCell(ev.fileName)}</td><td><code>${escapeHtml(ev.contentType)}</code></td><td class="num">${escapeHtml(formatByteCount(ev.size))}</td><td><code>${escapeHtml(ev.sha256)}</code></td><td>${htmlCell(linkRef)}</td><td class="nowrap">${htmlCell(formatHumanDateOrDateTime(ev.uploadedAt))}</td></tr>`;
      }),
      '</tbody></table>',
    );
  }
  appendixHtmlParts.push('</section>');

  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8" />',
    '<meta name="viewport" content="width=device-width, initial-scale=1" />',
    `<title>${escapeHtml(displayTitle)}</title>`,
    `<style${nonceAttr}>${EMBEDDED_REPORT_CSS}</style>`,
    '</head>',
    '<body>',
    '<main class="report-container">',
    '<header class="report-header">',
    `<h1><span aria-hidden="true">${escapeHtml(model.icon)}</span> ${escapeHtml(displayTitle)}</h1>`,
    `<dl class="cover-grid">${coverFields
      .map(
        (field) =>
          `<div class="cover-field"><dt>${escapeHtml(field.label)}</dt><dd>${field.valueHtml}</dd></div>`,
      )
      .join('')}</dl>`,
    '</header>',
    ...(summaryFirst
      ? [summaryHtmlParts.join('\n'), sectionBlocks.join('\n')]
      : [sectionBlocks.join('\n'), summaryHtmlParts.join('\n')]),
    nextStepsHtmlParts.join('\n'),
    appendixHtmlParts.join('\n'),
    '</main>',
    '</body>',
    '</html>\n',
  ].join('\n');
}
