import {
  FindingClassificationValues,
  REPORT_SECTION_ORDER,
  RiskLevelValues,
  type ReportChecklistItemLine,
  type ReportChecklistsBlock,
  type ReportModel,
  type ReportSection,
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

function escapeMarkdownInlineText(value: string): string {
  return value.replace(/<(?=[A-Za-z/!?])/g, '&lt;').replace(/`/g, '\\`');
}

function longestBacktickRun(value: string): number {
  let max = 0;
  for (const match of value.matchAll(/`+/g)) {
    if (match[0].length > max) {
      max = match[0].length;
    }
  }
  return max;
}

function mdCodeSpan(value: string): string {
  const clean = value.replace(/\r?\n/g, ' ').replace(/\s+/g, ' ').trim();
  const maxRun = longestBacktickRun(clean);
  const fence = '`'.repeat(maxRun + 1);
  return maxRun > 0 || clean.startsWith('`') || clean.endsWith('`')
    ? `${fence} ${clean} ${fence}`
    : `${fence}${clean}${fence}`;
}

function mdFencedCodeBlock(value: string, info = ''): string {
  const normalized = value.replace(/\r\n/g, '\n');
  const maxRun = longestBacktickRun(normalized);
  const fence = '`'.repeat(Math.max(3, maxRun + 1));
  const safeInfo = info.replace(/`/g, '');
  return [`${fence}${safeInfo}`, normalized, fence].join('\n');
}

function mdCell(value: string | number | null | undefined): string {
  if (value === null || value === undefined) {
    return '—';
  }
  const text = String(value).replace(/\r?\n/g, ' ').replace(/\s+/g, ' ').trim();
  if (text.length === 0) {
    return '—';
  }
  return escapeMarkdownInlineText(text).replace(/\|/g, '\\|');
}

function mdInline(value: string): string {
  return escapeMarkdownInlineText(value.replace(/\r?\n/g, ' ').replace(/\s+/g, ' ').trim());
}

function mdMultilineParagraphs(value: string): readonly string[] {
  return splitRichParagraphs(value).map((paragraph) =>
    paragraph
      .split('\n')
      .map((line) => escapeMarkdownInlineText(line.trim()))
      .join('  \n'),
  );
}

function mdActionCell(title: string, description: string | null): string {
  const safeTitle = mdCell(title);
  const paragraphs = splitRichParagraphs(description);
  if (paragraphs.length === 0) {
    return safeTitle;
  }
  const hasMultipleLines = paragraphs.length > 1 || paragraphs[0]!.includes('\n');
  if (!hasMultipleLines) {
    return `${safeTitle} — ${mdCell(paragraphs[0]!)}`;
  }
  const formattedDesc = paragraphs
    .map((paragraph) =>
      paragraph
        .split('\n')
        .map((line) => escapeMarkdownInlineText(line.trim()).replace(/\|/g, '\\|'))
        .join('<br>'),
    )
    .join('<br><br>');
  return `**${safeTitle}**<br>${formattedDesc}`;
}

function renderKeyRecommendationMarkdownLines(
  recommendation: string,
  index: number,
  codes: readonly string[],
): readonly string[] {
  const marker = `${index + 1}. `;
  const indent = ' '.repeat(marker.length);
  const codePrefix = codes.length > 0 ? `**${mdInline(codes.join(', '))}:** ` : '';
  const paragraphs = splitRichParagraphs(recommendation);
  if (paragraphs.length === 0) {
    return [`${marker}${codePrefix}${mdInline(recommendation)}`];
  }

  const out: string[] = [];
  paragraphs.forEach((paragraph, pIdx) => {
    if (pIdx > 0) {
      out.push('');
    }
    const rawLines = paragraph.split('\n');
    rawLines.forEach((rawLine, lIdx) => {
      const escapedLine = escapeMarkdownInlineText(rawLine.trim());
      const hardBreak = lIdx < rawLines.length - 1 ? '  ' : '';
      if (pIdx === 0 && lIdx === 0) {
        out.push(`${marker}${codePrefix}${escapedLine}${hardBreak}`);
      } else {
        out.push(`${indent}${escapedLine}${hardBreak}`);
      }
    });
  });
  return out;
}

function renderMatrixMarkdownTable(matrix: RiskMatrix): string {
  const lines: string[] = [
    `| Likelihood \\\\ Impact | ${IMPACT_AXIS_LABELS[1]} | ${IMPACT_AXIS_LABELS[2]} | ${IMPACT_AXIS_LABELS[3]} | ${IMPACT_AXIS_LABELS[4]} | ${IMPACT_AXIS_LABELS[5]} |`,
    '| --- | ---: | ---: | ---: | ---: | ---: |',
  ];

  for (let likelihood = 5; likelihood >= 1; likelihood -= 1) {
    const row = matrix[likelihood - 1] ?? [0, 0, 0, 0, 0];
    lines.push(
      `| **${LIKELIHOOD_AXIS_LABELS[likelihood]}** | ${row[0] ?? 0} | ${row[1] ?? 0} | ${row[2] ?? 0} | ${row[3] ?? 0} | ${row[4] ?? 0} |`,
    );
  }

  return lines.join('\n');
}

function renderChecklistItemMarkdownLine(item: ReportChecklistItemLine): string {
  const resultSuffix = ` *(${mdInline(formatItemResultLabel(item.result))})*`;
  const customSuffix = item.isCustom ? ' *(Custom)*' : '';
  const noteSuffix = item.note ? ` — ${mdInline(item.note)}` : '';
  return `- ${item.icon} **${mdInline(item.itemKey)}** ${mdInline(item.title)}${resultSuffix}${customSuffix}${noteSuffix}`;
}

function renderChecklistsMarkdown(checklists: ReportChecklistsBlock): string {
  const blocks: string[] = [
    '## Audit Checklists',
    '',
    `Overall checklist completion: **${checklists.overallProgress.completed}/${checklists.overallProgress.total} (${checklists.overallProgress.percent}%)**`,
  ];

  for (const tpl of checklists.templates) {
    blocks.push(
      '',
      `### Template: ${mdInline(tpl.templateName)} (\`${mdInline(tpl.templateKey)}\` v${tpl.version}) — ${tpl.progress.completed}/${tpl.progress.total} (${tpl.progress.percent}%)`,
    );

    for (const area of tpl.areas) {
      const progressSuffix = area.progress
        ? ` (${area.progress.completed}/${area.progress.total} · ${area.progress.percent}%)`
        : '';
      blocks.push(
        '',
        `#### Area ${area.number}: ${mdInline(area.title)} (\`${mdInline(area.areaKey)}\`)${progressSuffix}`,
      );
      if (area.objective.trim().length > 0) {
        blocks.push(`*Objective:* ${mdInline(area.objective)}`);
      }

      const notRepeatedCount = area.notRepeatedCount ?? 0;
      if (!area.hasApplicableItems) {
        blocks.push('', `_${area.emptyStateLabel ?? 'No applicable items'}_`);
      } else if (area.items.length === 0 && notRepeatedCount > 0) {
        blocks.push('', `_${formatNotRepeatedChecksLabel(notRepeatedCount)}_`);
      } else if (area.items.length === 0) {
        blocks.push('', `_${area.emptyStateLabel ?? 'No applicable items'}_`);
      } else {
        blocks.push('', ...area.items.map(renderChecklistItemMarkdownLine));
        if (notRepeatedCount > 0) {
          blocks.push(`- _${formatNotRepeatedChecksLabel(notRepeatedCount)}_`);
        }
      }
    }
  }

  if (checklists.customItems.length > 0) {
    blocks.push(
      '',
      '### Additional Custom Audit Checks',
      '',
      ...checklists.customItems.map(renderChecklistItemMarkdownLine),
    );
  }

  return blocks.join('\n');
}

function renderProfileSectionMarkdown(
  section: ReportSection,
  evidenceFileNameById: ReadonlyMap<string, string>,
): string {
  switch (section.key) {
    case 'assessor_statement': {
      const lines: string[] = ['## Assessor Statement & Independence'];
      lines.push('');
      lines.push(
        `- **Assessing Firm:** ${section.assessorFirm ? mdInline(section.assessorFirm) : '—'}`,
      );
      if (section.accreditation) {
        lines.push(
          `- **Accreditation:** ${mdInline(formatAccreditationLabel(section.accreditation))}`,
        );
      }
      if (section.engagementType) {
        lines.push(
          `- **Engagement Type:** ${mdInline(formatEngagementTypeLabel(section.engagementType))}`,
        );
      }
      if (section.periodUnderReview) {
        const startLabel =
          formatHumanDateOrDateTime(section.periodUnderReview.start) ??
          section.periodUnderReview.start;
        const endLabel =
          formatHumanDateOrDateTime(section.periodUnderReview.end) ?? section.periodUnderReview.end;
        lines.push(`- **Period Under Review:** ${mdInline(startLabel)} to ${mdInline(endLabel)}`);
      }
      if (section.samplingMethod) {
        lines.push(`- **Sampling Method:** ${mdInline(section.samplingMethod)}`);
      }
      if (section.independenceDeclaration) {
        lines.push(`- **Independence Declaration:** ${mdInline(section.independenceDeclaration)}`);
      }
      return lines.join('\n');
    }

    case 'opinion': {
      const lines: string[] = ['## Audit Opinion & Conformity Summary', ''];
      if (section.opinion) {
        const decidedAtLabel =
          formatHumanDateOrDateTime(section.opinion.decidedAt) ?? section.opinion.decidedAt;
        lines.push(
          `- **Overall Opinion:** **${mdInline(lookupLabel(OPINION_LABELS, section.opinion.value))}**`,
        );
        lines.push(`- **Opinion Statement:** ${mdInline(section.opinion.statement)}`);
        if (section.opinion.decidedBy) {
          lines.push(`- **Decided By:** ${mdInline(section.opinion.decidedBy)}`);
        }
        if (decidedAtLabel) {
          lines.push(`- **Decision Date:** ${mdInline(decidedAtLabel)}`);
        }
      } else {
        lines.push('_No formal audit opinion recorded yet._');
      }

      lines.push(
        '',
        '| Conformity Classification | Count |',
        '| --- | ---: |',
        ...FindingClassificationValues.map(
          (cls) =>
            `| ${mdCell(lookupLabel(CLASSIFICATION_LABELS, cls))} | ${section.classificationCounts[cls]} |`,
        ),
      );
      return lines.join('\n');
    }

    case 'trigger_summary': {
      const lines: string[] = ['## Event Trigger Summary', ''];
      lines.push(
        `- **Trigger:** ${section.trigger ? mdInline(lookupLabel(TRIGGER_LABELS, section.trigger)) : '—'}`,
      );
      if (section.triggerDate) {
        const eventDateLabel =
          formatHumanDateOrDateTime(section.triggerDate) ?? section.triggerDate;
        lines.push(`- **Event Date:** ${mdInline(eventDateLabel)}`);
      }
      if (section.deadline) {
        const deadlineLabel = formatHumanDateOrDateTime(section.deadline) ?? section.deadline;
        const statusSuffix = section.deadlineStatus
          ? ` — **${mdInline(lookupLabel(DEADLINE_STATUS_LABELS, section.deadlineStatus))}**`
          : '';
        lines.push(`- **Review Deadline:** ${mdInline(deadlineLabel)}${statusSuffix}`);
      }
      if (section.triggerReference) {
        lines.push(`- **Reference:** ${mdInline(section.triggerReference)}`);
      }
      if (section.description) {
        lines.push(`- **Summary:** ${mdInline(section.description)}`);
      }
      return lines.join('\n');
    }

    case 'timeline': {
      const lines: string[] = ['## Event & Incident Timeline', ''];
      if (section.entries.length === 0) {
        lines.push('_No timeline entries recorded._');
        return lines.join('\n');
      }
      lines.push(
        '| Timestamp (UTC) | Description | Source | Evidence IDs |',
        '| --- | --- | --- | --- |',
        ...section.entries.map(
          (entry) =>
            `| ${mdCell(formatHumanDateOrDateTime(entry.at))} | ${mdCell(entry.description)} | ${mdCell(entry.source)} | ${mdCell(entry.evidenceIds.join(', ') || null)} |`,
        ),
      );
      return lines.join('\n');
    }

    case 'root_cause_and_lessons': {
      return [
        '## Root Cause & Lessons Learned',
        '',
        `- **Root Cause:** ${section.rootCause ? mdInline(section.rootCause) : 'Not recorded'}`,
        `- **Lessons Learned:** ${section.lessonsLearned ? mdInline(section.lessonsLearned) : 'Not recorded'}`,
      ].join('\n');
    }

    case 'contract_requirements': {
      const lines: string[] = ['## Contractual & Supplier Requirements', ''];
      lines.push(
        `- **Contract / Program Reference:** ${section.contractReference ? mdInline(section.contractReference) : '—'}`,
      );
      lines.push(
        `- **Data Categories Shared:** ${section.dataShared.length > 0 ? section.dataShared.map(mdInline).join(', ') : 'None specified'}`,
      );
      if (section.contractualRequirements.length > 0) {
        lines.push(
          '',
          '| Contractual Requirement | Status | Notes |',
          '| --- | --- | --- |',
          ...section.contractualRequirements.map(
            (req) =>
              `| ${mdCell(req.requirement)} | ${mdCell(lookupLabel(CONTROL_STATUS_LABELS, req.status))} | ${mdCell(req.note)} |`,
          ),
        );
      }
      return lines.join('\n');
    }

    case 'control_conformity': {
      const lines: string[] = ['## Control Conformity Table'];
      if (section.frameworks.length === 0) {
        lines.push('', '_No in-scope compliance frameworks recorded._');
        return lines.join('\n');
      }
      for (const fw of section.frameworks) {
        lines.push('', `### ${mdInline(fw.frameworkName)} (\`${mdInline(fw.frameworkKey)}\`)`);
        if (fw.controls.length === 0) {
          lines.push('', '_No controls defined._');
          continue;
        }
        lines.push(
          '',
          '| Control ID | Control Title | Derived Status | Override | Effective Status | Mapped Items | Justification |',
          '| --- | --- | --- | --- | --- | --- | --- |',
          ...fw.controls.map(
            (ctrl) =>
              `| \`${mdCell(ctrl.controlId)}\` | ${mdCell(ctrl.title)} | ${mdCell(lookupLabel(CONTROL_STATUS_LABELS, ctrl.derivedStatus))} | ${mdCell(ctrl.overrideStatus ? lookupLabel(CONTROL_STATUS_LABELS, ctrl.overrideStatus) : null)} | **${mdCell(lookupLabel(CONTROL_STATUS_LABELS, ctrl.effectiveStatus))}** | ${mdCell(ctrl.mappedItemKeys.join(', ') || null)} | ${mdCell(ctrl.overrideJustification)} |`,
          ),
        );
      }
      return lines.join('\n');
    }

    case 'framework_coverage': {
      const lines: string[] = ['## Compliance Framework Coverage', ''];
      if (section.frameworks.length === 0) {
        lines.push('_No framework coverage metrics available._');
        return lines.join('\n');
      }
      lines.push(
        '| Framework | In Scope | Assessed | Met | Partially Met | Not Met | Not Assessed | Not Covered | Coverage |',
        '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
        ...section.frameworks.map((fw) => {
          const c = fw.coverage;
          return `| ${mdCell(fw.frameworkName)} (\`${mdCell(fw.frameworkKey)}\`) | ${c.total} | ${c.assessed} | ${c.byStatus.MET} | ${c.byStatus.PARTIALLY_MET} | ${c.byStatus.NOT_MET} | ${c.byStatus.NOT_ASSESSED} | ${c.byStatus.NOT_COVERED} | **${c.percent.toFixed(1)}%** |`;
        }),
      );
      return lines.join('\n');
    }

    case 'internal_readiness': {
      const lines: string[] = ['## Internal Audit Context & Readiness', ''];
      if (section.purpose) {
        lines.push(`- **Purpose:** ${mdInline(formatAuditPurposeLabel(section.purpose))}`);
      }
      if (section.independenceNote) {
        lines.push(`- **Auditor Independence:** ${mdInline(section.independenceNote)}`);
      }
      if (section.upcomingExternalAudit) {
        lines.push(`- **Target External Audit:** ${mdInline(section.upcomingExternalAudit)}`);
      }
      if (section.isReadinessAudit) {
        lines.push('', '### External Audit Readiness — Non-Conforming Controls', '');
        if (section.nonConformingControls.length === 0) {
          lines.push('_All assessed framework controls currently conform._');
        } else {
          lines.push(
            '| Framework | Control ID | Title | Current Status |',
            '| --- | --- | --- | --- |',
            ...section.nonConformingControls.map(
              (ctrl) =>
                `| \`${mdCell(ctrl.frameworkKey)}\` | \`${mdCell(ctrl.controlId)}\` | ${mdCell(ctrl.title)} | ${mdCell(lookupLabel(CONTROL_STATUS_LABELS, ctrl.effectiveStatus))} |`,
            ),
          );
        }
      }
      return lines.join('\n');
    }

    case 'risk_register': {
      const lines: string[] = ['## Risk Register & Asset Inventory', ''];
      lines.push(
        `- **Methodology:** ${section.methodology ? mdInline(formatRiskMethodologyLabel(section.methodology)) : '—'}`,
      );
      lines.push(
        `- **Risk Appetite Threshold:** ${section.riskAppetite !== null ? `${section.riskAppetite} / 25` : '—'}`,
      );

      if (section.assets.length > 0) {
        lines.push(
          '',
          '### Auditee Asset Inventory',
          '',
          '| Asset | Type | Owner | C | I | A |',
          '| --- | --- | --- | ---: | ---: | ---: |',
          ...section.assets.map(
            (asset) =>
              `| ${mdCell(asset.name)} | ${mdCell(asset.type)} | ${mdCell(asset.owner)} | ${asset.confidentiality} | ${asset.integrity} | ${asset.availability} |`,
          ),
        );
      }

      lines.push('', '### Risk Register Entries', '');
      if (section.entries.length === 0) {
        lines.push('_No risk entries recorded._');
      } else {
        lines.push(
          '| Code | Risk Title | Assets | Threat | Vulnerability | Inherent | Residual | Above Appetite | Treatment | Owner | Due Date | Status |',
          '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |',
          ...section.entries.map(
            (entry) =>
              `| \`${mdCell(entry.code)}\` | ${mdCell(entry.title)} | ${mdCell(entry.assetNames.join(', ') || null)} | ${mdCell(entry.threat)} | ${mdCell(entry.vulnerability)} | ${mdCell(lookupLabel(RISK_LEVEL_LABELS, entry.inherentLevel))} (${entry.inherentScore}) | **${mdCell(lookupLabel(RISK_LEVEL_LABELS, entry.residualLevel))} (${entry.residualScore})** | ${entry.aboveAppetite ? 'Yes' : 'No'} | ${mdCell(entry.treatment ? lookupLabel(RISK_TREATMENT_LABELS, entry.treatment) : null)} | ${mdCell(entry.ownerName)} | ${mdCell(formatHumanDateOrDateTime(entry.dueDate))} | ${mdCell(lookupLabel(RISK_STATUS_LABELS, entry.status))} |`,
          ),
        );
      }
      return lines.join('\n');
    }

    case 'inherent_vs_residual_matrix': {
      return [
        '## Inherent vs. Residual Risk Matrices',
        '',
        '### Inherent Risk Matrix (5×5)',
        '',
        renderMatrixMarkdownTable(section.inherent),
        '',
        '### Residual Risk Matrix (5×5)',
        '',
        renderMatrixMarkdownTable(section.residual),
      ].join('\n');
    }

    case 'treatment_plan': {
      const lines: string[] = ['## Risk Treatment Plan', ''];
      if (section.riskAppetite !== null) {
        lines.push(`Risk Appetite Threshold: **${section.riskAppetite} / 25**`, '');
      }
      if (section.entries.length === 0) {
        lines.push('_No risk treatment entries recorded._');
        return lines.join('\n');
      }
      lines.push(
        '| Code | Risk | Residual Risk | Above Appetite | Treatment | Plan / Acceptance | Owner | Due Date | Status |',
        '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
        ...section.entries.map((entry) => {
          const acceptedAtLabel =
            formatHumanDateOrDateTime(entry.acceptedAt) ?? entry.acceptedAt ?? null;
          const detailsText =
            entry.treatmentDetails ??
            (entry.acceptedBy
              ? `Accepted by ${entry.acceptedBy}${acceptedAtLabel ? ` (${acceptedAtLabel})` : ''}`
              : null);
          return `| \`${mdCell(entry.code)}\` | ${mdCell(entry.title)} | ${mdCell(lookupLabel(RISK_LEVEL_LABELS, entry.residualLevel))} (${entry.residualScore}) | ${entry.aboveAppetite ? 'Yes' : 'No'} | ${mdCell(entry.treatment ? lookupLabel(RISK_TREATMENT_LABELS, entry.treatment) : null)} | ${mdCell(detailsText)} | ${mdCell(entry.ownerName)} | ${mdCell(formatHumanDateOrDateTime(entry.dueDate))} | ${mdCell(lookupLabel(RISK_STATUS_LABELS, entry.status))} |`;
        }),
      );
      return lines.join('\n');
    }

    case 'retest_results': {
      const lines: string[] = ['## Re-test Results', ''];
      if (section.sourceAuditTitle) {
        lines.push(`- **Original Audit:** ${mdInline(section.sourceAuditTitle)}`, '');
      }
      lines.push(
        `Total findings re-tested: **${section.totals.total}** — **Fixed:** ${section.totals.FIXED} · **Partially Fixed:** ${section.totals.PARTIALLY_FIXED} · **Not Fixed:** ${section.totals.NOT_FIXED} · **Not Tested:** ${section.totals.NOT_TESTED} · **Pending:** ${section.totals.PENDING}`,
        '',
      );
      if (section.items.length === 0) {
        lines.push('_No re-test items recorded._');
        return lines.join('\n');
      }
      lines.push(
        '| Code | Title | Original Risk | Result | Notes | Date |',
        '| --- | --- | --- | --- | --- | --- |',
        ...section.items.map(
          (item) =>
            `| ${mdCodeSpan(item.code)} | ${mdCell(item.title)} | **${mdCell(lookupLabel(RISK_LEVEL_LABELS, item.originalRiskLevel))}** (${item.originalRiskScore}: ${item.originalLikelihood}×${item.originalImpact}) | **${mdCell(lookupLabel(RETEST_OUTCOME_LABELS, item.outcome))}** | ${mdCell(item.notes)} | ${mdCell(formatHumanDateOrDateTime(item.testedAt))} |`,
        ),
      );
      return lines.join('\n');
    }

    case 'engagement_overview': {
      const startLabel = formatHumanDateOrDateTime(section.windowStart);
      const endLabel = formatHumanDateOrDateTime(section.windowEnd);
      const signedDateLabel = formatHumanDateOrDateTime(section.signedDate);
      const lines: string[] = ['## Engagement Scope & Rules of Engagement', ''];
      lines.push(
        `- **In Scope:** ${section.inScope.length > 0 ? section.inScope.map(mdCodeSpan).join('; ') : 'None recorded'}`,
        `- **Out of Scope:** ${section.outOfScope.length > 0 ? section.outOfScope.map(mdCodeSpan).join('; ') : 'None recorded'}`,
        `- **Testing Dates:** ${
          startLabel || endLabel
            ? `${mdInline(startLabel ?? '—')} to ${mdInline(endLabel ?? '—')}`
            : 'Not specified'
        }`,
        `- **Testing Approach:** ${formatTestApproachLabel(section.testApproach)}`,
      );
      if (section.testingWindows) {
        lines.push(`- **Testing Windows:** ${mdInline(section.testingWindows)}`);
      }
      lines.push(
        `- **Allowed Techniques:** ${section.allowedTechniques.length > 0 ? section.allowedTechniques.map(mdInline).join('; ') : 'None recorded'}`,
        `- **Forbidden Techniques:** ${section.forbiddenTechniques.length > 0 ? section.forbiddenTechniques.map(mdInline).join('; ') : 'None specified'}`,
        `- **Authorized Source IPs:** ${section.sourceIps.length > 0 ? section.sourceIps.map(mdCodeSpan).join(', ') : 'None specified'}`,
      );
      const automatedScanning = describeAutomatedScanning(section.automatedScanning);
      if (automatedScanning === null) {
        lines.push(`- **Automated Scanning:** ${AUTOMATED_SCANNING_NOT_PERMITTED_TEXT}`);
      } else {
        const kindsMd = automatedScanning.kinds
          .map((kind) =>
            kind.description.length > 0
              ? `${mdInline(kind.label)} — ${mdInline(kind.description)}`
              : mdInline(kind.label),
          )
          .join('; ');
        lines.push(
          '- **Automated Scanning:**',
          `  - **Permitted Scans:** ${kindsMd}`,
          `  - **Maximum Request Rate:** ${mdInline(automatedScanning.rateText)}`,
          `  - **Permitted Hours:** ${mdInline(automatedScanning.hoursText)}`,
        );
      }
      lines.push(
        `- **Data Handling & Destruction:** ${section.dataHandling ? mdInline(section.dataHandling) : 'Not recorded'}`,
      );
      if (section.thirdPartyPermission) {
        lines.push(`- **Third-Party Permission:** ${mdInline(section.thirdPartyPermission)}`);
      }
      if (section.stopConditions) {
        lines.push(`- **Stop Conditions:** ${mdInline(section.stopConditions)}`);
      }
      lines.push(
        `- **Rules of Engagement Sign-Off:** ${
          section.signedBy
            ? `${mdInline(section.signedBy)}${signedDateLabel ? ` (${mdInline(signedDateLabel)})` : ''}`
            : 'Unsigned'
        }`,
      );
      return lines.join('\n');
    }

    case 'attack_narrative': {
      const lines: string[] = ['## Penetration Test Attack Narrative', ''];
      if (section.testApproach) {
        lines.push(`- **Testing Approach:** ${formatTestApproachLabel(section.testApproach)}`, '');
      }
      if (section.steps.length === 0) {
        lines.push('_No attack narrative steps recorded._');
        return lines.join('\n');
      }
      section.steps.forEach((step, idx) => {
        const findingCodes = step.findingCodes ?? [];
        const evidenceLabels = resolveAttackStepEvidenceLabels(step, evidenceFileNameById);
        const formattedAt = formatHumanDateOrDateTime(step.at);
        const prefix = formattedAt ? `**${mdInline(formattedAt)}** — ` : '';
        const refParts: string[] = [];
        if (findingCodes.length > 0) {
          refParts.push(`Linked findings: ${findingCodes.map(mdCodeSpan).join(', ')}`);
        }
        if (evidenceLabels.length > 0) {
          refParts.push(`Evidence: ${evidenceLabels.map(mdCodeSpan).join(', ')}`);
        }
        const refSuffix = refParts.length > 0 ? ` *(${refParts.join('; ')})*` : '';
        lines.push(`${idx + 1}. ${prefix}${mdInline(step.description)}${refSuffix}`);
      });
      return lines.join('\n');
    }

    case 'finding_details': {
      const lines: string[] = ['## Finding Details'];
      const findings = section.findings ?? [];
      if (findings.length === 0) {
        lines.push('', '_No reportable findings recorded._');
        return lines.join('\n');
      }
      for (const f of findings) {
        lines.push('', `### ${mdInline(f.code)}: ${mdInline(f.title)}`, '');
        const metaLines: string[] = [
          `- **Risk Rating:** **${mdInline(lookupLabel(RISK_LEVEL_LABELS, f.riskLevel))}** (Score ${f.riskScore}: ${f.likelihood}×${f.impact})`,
          `- **Status:** ${mdInline(lookupLabel(FINDING_STATUS_LABELS, f.status))}`,
        ];
        if (f.classification) {
          metaLines.push(
            `- **Classification:** ${mdInline(lookupLabel(CLASSIFICATION_LABELS, f.classification))}`,
          );
        }
        if (f.cvssScore !== null || f.cvssVector) {
          const sevLabel = f.cvssSeverity
            ? ` ${mdInline(lookupLabel(CVSS_SEVERITY_LABELS, f.cvssSeverity))}`
            : '';
          const scorePart =
            f.cvssScore !== null ? `**${f.cvssScore.toFixed(1)}${sevLabel}**` : 'Recorded';
          const vecPart = f.cvssVector ? ` (${mdCodeSpan(f.cvssVector)})` : '';
          metaLines.push(`- **CVSS 4.0:** ${scorePart}${vecPart}`);
        }
        if (f.cweId) {
          metaLines.push(`- **CWE:** ${mdCodeSpan(f.cweId)}`);
        }
        metaLines.push(`- **Checklist Area:** ${mdCodeSpan(f.areaKey)}`);
        const linkedItemKeys = f.linkedItemKeys ?? [];
        if (linkedItemKeys.length > 0) {
          metaLines.push(`- **Linked Checks:** ${linkedItemKeys.map(mdCodeSpan).join(', ')}`);
        }
        if (f.affectedAsset) {
          metaLines.push(`- **Affected Asset:** ${mdCodeSpan(f.affectedAsset)}`);
        }
        lines.push(...metaLines);

        const locations = f.affectedLocations ?? [];
        if (locations.length > 0) {
          lines.push('', '#### Affected Locations', '');
          for (const loc of locations) {
            const methodPrefix = loc.method ? `${loc.method} ` : '';
            const paramSuffix = loc.parameter ? ` — parameter: ${mdCodeSpan(loc.parameter)}` : '';
            lines.push(`- ${mdCodeSpan(`${methodPrefix}${loc.url}`)}${paramSuffix}`);
          }
        }

        const descriptionParagraphs = mdMultilineParagraphs(f.description);
        lines.push(
          '',
          '#### Description',
          '',
          descriptionParagraphs.length > 0
            ? descriptionParagraphs.join('\n\n')
            : mdInline(f.description),
        );

        if (f.stepsToReproduce) {
          lines.push(
            '',
            '#### Steps to Reproduce',
            '',
            mdFencedCodeBlock(f.stepsToReproduce, 'text'),
          );
        }
        if (f.proofRequest) {
          lines.push('', '#### HTTP Request Proof', '', mdFencedCodeBlock(f.proofRequest, 'http'));
        }
        if (f.proofResponse) {
          lines.push(
            '',
            '#### HTTP Response Proof',
            '',
            mdFencedCodeBlock(f.proofResponse, 'http'),
          );
        }

        const evidenceNames = f.evidenceFileNames ?? [];
        if (evidenceNames.length > 0) {
          lines.push(
            '',
            '#### Supporting Evidence Files',
            '',
            ...evidenceNames.map((name) => `- ${mdCodeSpan(name)}`),
          );
        }

        const remediationParagraphs = f.remediation ? mdMultilineParagraphs(f.remediation) : [];
        lines.push(
          '',
          '#### Remediation',
          '',
          remediationParagraphs.length > 0
            ? remediationParagraphs.join('\n\n')
            : '_No remediation guidance recorded._',
        );

        const refs = f.references ?? [];
        if (refs.length > 0) {
          lines.push('', '#### References', '', ...refs.map((ref) => `- ${mdInline(ref)}`));
        }
      }
      return lines.join('\n');
    }

    case 'social_engineering_results': {
      const lines: string[] = ['## Social Engineering Campaign Results (Aggregate Only)', ''];
      if (section.campaigns.length === 0) {
        lines.push('_No social engineering campaigns recorded._');
      } else {
        lines.push(
          '| Campaign | Window | Population | Sent | Delivered | Opened | Clicked | Submitted | Reported | First Report |',
          '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
          ...section.campaigns.map((camp) => {
            const startLabel = formatHumanDateOrDateTime(camp.startAt);
            const endLabel = formatHumanDateOrDateTime(camp.endAt);
            const windowLabel =
              startLabel || endLabel ? `${startLabel ?? '—'} → ${endLabel ?? '—'}` : '—';
            const firstReportLabel =
              camp.metrics.minutesToFirstReport !== null
                ? `${camp.metrics.minutesToFirstReport} min`
                : null;
            return `| ${mdCell(lookupLabel(SE_CAMPAIGN_TYPE_LABELS, camp.type))} | ${mdCell(windowLabel)} | ${camp.populationSize} | ${camp.metrics.sent} | ${camp.metrics.delivered} (${formatRatePercent(camp.rates.deliveryRate)}) | ${camp.metrics.opened} (${formatRatePercent(camp.rates.openRate)}) | ${camp.metrics.clicked} (${formatRatePercent(camp.rates.clickRate)}) | ${camp.metrics.submitted} (${formatRatePercent(camp.rates.submitRate)}) | ${camp.metrics.reported} (${formatRatePercent(camp.rates.reportRate)}) | ${mdCell(firstReportLabel)} |`;
          }),
        );
      }
      lines.push('', `> ${section.footnote}`);
      return lines.join('\n');
    }

    case 'area_checklists': {
      return renderChecklistsMarkdown({
        overallProgress: section.overallProgress,
        templates: section.templates,
        customItems: section.customItems,
      });
    }

    case 'scan_coverage': {
      return [
        '## Configuration Baselines & Tool Coverage',
        '',
        `- **Configuration Baselines:** ${section.baselines.length > 0 ? section.baselines.map(mdInline).join(', ') : 'None specified'}`,
        `- **Assessment Tools Used:** ${section.toolsUsed.length > 0 ? section.toolsUsed.map(mdInline).join(', ') : 'None specified'}`,
        ...(section.notes ? [`- **Coverage Notes:** ${mdInline(section.notes)}`] : []),
      ].join('\n');
    }

    case 'corrective_action_plan': {
      const lines: string[] = ['## Supplier Corrective Action Plans (CAP)', ''];
      if (section.deadlineDays !== null) {
        lines.push(
          `CAP Submission Window: **${section.deadlineDays} days from report publication**`,
          '',
        );
      }
      if (section.plans.length === 0) {
        lines.push('_No corrective action plans submitted._');
        return lines.join('\n');
      }
      lines.push(
        '| Finding | Planned Action | Responsible Owner | Target Date | Decision | Review Comment |',
        '| --- | --- | --- | --- | --- | --- |',
        ...section.plans.map(
          (plan) =>
            `| \`${mdCell(plan.findingCode)}\` ${mdCell(plan.findingTitle)} | ${mdCell(plan.plannedAction)} | ${mdCell(plan.ownerName)} | ${mdCell(formatHumanDateOrDateTime(plan.targetDate))} | **${mdCell(lookupLabel(CAP_DECISION_LABELS, plan.decision))}** | ${mdCell(plan.decisionComment ?? plan.comment)} |`,
        ),
      );
      return lines.join('\n');
    }

    case 'evidence_request_status': {
      const lines: string[] = [
        '## Client Evidence Request Status',
        '',
        `Summary: **${section.summary.total}** total (**${section.summary.accepted}** accepted, **${section.summary.provided}** provided, **${section.summary.requested}** pending, **${section.summary.rejected}** rejected)`,
        '',
      ];
      if (section.requests.length === 0) {
        lines.push('_No evidence requests recorded._');
        return lines.join('\n');
      }
      lines.push(
        '| Evidence Request | Mapped Controls | Requested From | Due Date | Status |',
        '| --- | --- | --- | --- | --- |',
        ...section.requests.map(
          (req) =>
            `| ${mdCell(req.title)} | ${mdCell(req.controlRefs.join(', ') || null)} | ${mdCell(req.requestedFrom)} | ${mdCell(formatHumanDateOrDateTime(req.dueDate))} | ${mdCell(lookupLabel(EVIDENCE_REQUEST_STATUS_LABELS, req.status))} |`,
        ),
      );
      return lines.join('\n');
    }

    default: {
      const exhaustive: never = section;
      throw new RangeError(`Unhandled report section: ${JSON.stringify(exhaustive)}`);
    }
  }
}

/**
 * Renders an immutable `ReportModel` into GitHub-Flavored Markdown strictly adhering to
 * `SPEC FR-61`, `FR-102`, and `PLAN 6.2`:
 * - Line 1 begins with `🔒 **{model.title}**` (so Vulnerability & configuration website reports
 *   begin with `🔒 **Website Security Audit Checklist for ...`).
 * - Renders cover block, all profile sections in fixed `REPORT_SECTION_ORDER` (always including
 *   per-area checkbox lists with `✅ ❌ ⚠️ ➖ ⬜`), Audit Summary with 5×5 risk matrix, Next Steps
 *   actions + follow-up schedule, and Appendix.
 */
export function toMarkdown(model: ReportModel): string {
  const blocks: string[] = [];
  const displayTitle = formatDisplayReportTitle(model.title);

  // 1. Required FR-61 / PLAN 6.2 Title line
  blocks.push(`${model.icon} **${mdInline(displayTitle)}**`);

  // 2. Cover block (FR-61, FR-102)
  const coverLines: string[] = [
    '## Engagement Overview',
    '',
    `- **Organization:** ${mdInline(model.cover.organizationName)}`,
    `- **Audit ID:** \`${mdInline(model.cover.auditId)}\``,
    `- **Audit Party:** ${mdInline(lookupLabel(PARTY_LABELS, model.cover.party))}`,
    `- **Objectives:** ${model.cover.objectives.map((obj, idx) => `${mdInline(lookupLabel(OBJECTIVE_LABELS, obj))}${idx === 0 ? ' *(Primary)*' : ''}`).join(', ')}`,
    `- **Auditee:** ${mdInline(model.cover.auditee.name)}`,
    `- **Targets:** ${model.cover.targets
      .map(
        (t) =>
          `${mdInline(t.name)} (${mdInline(lookupLabel(TARGET_TYPE_LABELS, t.type))}${t.environment ? `, ${mdInline(t.environment)}` : ''})`,
      )
      .join('; ')}`,
    `- **Report Audience:** ${mdInline(model.cover.reportAudience)}`,
  ];

  if (model.cover.leadAuditor) {
    coverLines.push(`- **Lead Auditor:** ${mdInline(model.cover.leadAuditor)}`);
  }
  if (model.cover.auditors.length > 0) {
    coverLines.push(`- **Audit Team:** ${model.cover.auditors.map(mdInline).join(', ')}`);
  }
  if (model.cover.assessor) {
    const assessorParts = [
      mdInline(model.cover.assessor.firm),
      ...(model.cover.assessor.accreditation
        ? [mdInline(formatAccreditationLabel(model.cover.assessor.accreditation))]
        : []),
      ...(model.cover.assessor.engagementType
        ? [mdInline(formatEngagementTypeLabel(model.cover.assessor.engagementType))]
        : []),
    ];
    coverLines.push(`- **Independent Assessor:** ${assessorParts.join(' · ')}`);
  }
  if (model.cover.periodUnderReview) {
    const startLabel =
      formatHumanDateOrDateTime(model.cover.periodUnderReview.start) ??
      model.cover.periodUnderReview.start;
    const endLabel =
      formatHumanDateOrDateTime(model.cover.periodUnderReview.end) ??
      model.cover.periodUnderReview.end;
    coverLines.push(`- **Period Under Review:** ${mdInline(startLabel)} to ${mdInline(endLabel)}`);
  }
  if (model.cover.contractReference) {
    coverLines.push(
      `- **Contract / Program Reference:** ${mdInline(model.cover.contractReference)}`,
    );
  }
  const publishedAtLabel = formatHumanDateOrDateTime(model.cover.publishedAt);
  coverLines.push(
    `- **Publication Timestamp:** ${publishedAtLabel ? mdInline(publishedAtLabel) : 'Draft Preview'}`,
  );
  blocks.push(coverLines.join('\n'));

  // 3. Profile sections in canonical FR-102 order, guaranteeing per-area checklists appear once
  const evidenceFileNameById = new Map<string, string>(
    (model.appendix?.evidenceIndex ?? []).map((ev) => [ev.id, ev.fileName] as const),
  );
  const profileSectionBlocks: string[] = [];
  const hasAreaChecklistsSection = model.sections.some((s) => s.key === 'area_checklists');
  const hasFindingDetailsSection = model.sections.some((s) => s.key === 'finding_details');
  const checklistsRank = REPORT_SECTION_ORDER.indexOf('area_checklists');
  let checklistsInserted = hasAreaChecklistsSection;

  for (const section of model.sections) {
    const rank = REPORT_SECTION_ORDER.indexOf(section.key);
    if (!checklistsInserted && rank > checklistsRank) {
      profileSectionBlocks.push(renderChecklistsMarkdown(model.checklists));
      checklistsInserted = true;
    }
    profileSectionBlocks.push(renderProfileSectionMarkdown(section, evidenceFileNameById));
  }

  if (!checklistsInserted) {
    profileSectionBlocks.push(renderChecklistsMarkdown(model.checklists));
  }

  // 4. Executive Summary (`summaryPosition === 'FIRST'`) or Audit Summary (FR-61 / FR-114)
  const summaryFirst = model.summaryPosition === 'FIRST';
  const totalsMarkdownLine =
    `Total reportable findings: **${model.summary.totalFindings}** (**${model.summary.openFindings}** open) — ` +
    RiskLevelValues.map(
      (lvl) =>
        `**${RISK_LEVEL_LABELS[lvl]}:** ${model.summary.countsByRiskLevel[lvl]} (${model.summary.openCountsByRiskLevel[lvl]} open)`,
    ).join(' · ');

  const overviewParagraphs: string[] = [];
  // FR-82 / FR-114: reviewed narrative overview (older snapshots have no `overview` key).
  if (model.summary.overview) {
    if (summaryFirst) {
      overviewParagraphs.push(...mdMultilineParagraphs(model.summary.overview));
    } else {
      for (const paragraph of model.summary.overview.split(/\n\s*\n/)) {
        const text = paragraph.replace(/\s+/g, ' ').trim();
        if (text.length > 0) {
          overviewParagraphs.push(mdInline(text));
        }
      }
    }
  }

  const summaryLines: string[] = [summaryFirst ? '## Executive Summary' : '## Audit Summary', ''];

  if (summaryFirst) {
    for (const para of overviewParagraphs) {
      summaryLines.push(para, '');
    }
    summaryLines.push(totalsMarkdownLine, '');
  } else {
    summaryLines.push(totalsMarkdownLine, '');
    for (const para of overviewParagraphs) {
      summaryLines.push(para, '');
    }
  }

  summaryLines.push('### Most Critical Vulnerabilities', '');

  if (model.summary.topFindings.length === 0) {
    summaryLines.push('_No reportable findings recorded._');
  } else {
    for (const finding of model.summary.topFindings) {
      const classificationBadge = finding.classification
        ? ` · ${mdInline(lookupLabel(CLASSIFICATION_LABELS, finding.classification))}`
        : '';
      summaryLines.push(
        `- **${mdInline(finding.code)} — ${mdInline(finding.title)}** (${mdInline(lookupLabel(RISK_LEVEL_LABELS, finding.riskLevel))}, Score ${finding.riskScore} [${finding.likelihood}×${finding.impact}]${classificationBadge}, Status: ${mdInline(lookupLabel(FINDING_STATUS_LABELS, finding.status))}): ${mdInline(finding.description)}`,
      );
    }
  }

  summaryLines.push('', '### Key Recommendations', '');
  if (model.summary.keyRecommendations.length === 0) {
    summaryLines.push('_No remediation recommendations recorded._');
  } else {
    model.summary.keyRecommendations.forEach((rec, idx) => {
      const codes = resolveKeyRecommendationFindingCodes(model.summary, idx, rec);
      summaryLines.push(...renderKeyRecommendationMarkdownLines(rec, idx, codes));
    });
  }

  summaryLines.push(
    '',
    '### Risk Assessment Matrix (Open Findings, 5×5)',
    '',
    renderMatrixMarkdownTable(model.summary.riskMatrix),
    '',
    '### Findings Register',
    '',
  );

  const showClassification =
    model.cover.findingScheme === 'CONFORMITY' ||
    model.summary.findings.some((f) => f.classification !== null);

  if (model.summary.findings.length === 0) {
    summaryLines.push('_No findings recorded._');
  } else if (showClassification) {
    summaryLines.push(
      '| Code | Title | Area | Risk (L×I) | Classification | CVSS 4.0 | Status | Linked Items |',
      '| --- | --- | --- | --- | --- | --- | --- | --- |',
      ...model.summary.findings.map((f) => {
        const cvssText = hasFindingDetailsSection
          ? f.cvssScore !== null
            ? f.cvssScore.toFixed(1)
            : null
          : f.cvssScore !== null
            ? `${f.cvssScore.toFixed(1)}${f.cvssVector ? ` (${f.cvssVector})` : ''}`
            : f.cvssVector;
        return `| \`${mdCell(f.code)}\` | ${mdCell(f.title)} | \`${mdCell(f.areaKey)}\` | **${mdCell(lookupLabel(RISK_LEVEL_LABELS, f.riskLevel))}** (${f.riskScore}: ${f.likelihood}×${f.impact}) | ${mdCell(f.classification ? lookupLabel(CLASSIFICATION_LABELS, f.classification) : null)} | ${mdCell(cvssText)} | ${mdCell(lookupLabel(FINDING_STATUS_LABELS, f.status))} | ${mdCell(f.linkedItemKeys.join(', ') || null)} |`;
      }),
    );
  } else {
    summaryLines.push(
      '| Code | Title | Area | Risk (L×I) | CVSS 4.0 | Status | Linked Items |',
      '| --- | --- | --- | --- | --- | --- | --- |',
      ...model.summary.findings.map((f) => {
        const cvssText = hasFindingDetailsSection
          ? f.cvssScore !== null
            ? f.cvssScore.toFixed(1)
            : null
          : f.cvssScore !== null
            ? `${f.cvssScore.toFixed(1)}${f.cvssVector ? ` (${f.cvssVector})` : ''}`
            : f.cvssVector;
        return `| \`${mdCell(f.code)}\` | ${mdCell(f.title)} | \`${mdCell(f.areaKey)}\` | **${mdCell(lookupLabel(RISK_LEVEL_LABELS, f.riskLevel))}** (${f.riskScore}: ${f.likelihood}×${f.impact}) | ${mdCell(cvssText)} | ${mdCell(lookupLabel(FINDING_STATUS_LABELS, f.status))} | ${mdCell(f.linkedItemKeys.join(', ') || null)} |`;
      }),
    );
  }
  const summaryBlock = summaryLines.join('\n');
  if (summaryFirst) {
    blocks.push(summaryBlock, ...profileSectionBlocks);
  } else {
    blocks.push(...profileSectionBlocks, summaryBlock);
  }

  // 5. Next Steps (FR-61)
  const nextStepsLines: string[] = ['## Next Steps', '', '### Remediation Action Plan', ''];
  if (model.nextSteps.actions.length === 0) {
    nextStepsLines.push('_No remediation actions recorded._');
  } else {
    nextStepsLines.push(
      '| Action | Linked Findings | Responsible Party | Timeline (Due Date) | Required Resources | Status |',
      '| --- | --- | --- | --- | --- | --- |',
      ...model.nextSteps.actions.map((act) => {
        return `| ${mdActionCell(act.title, act.description)} | ${mdCell(act.linkedFindingCodes.join(', ') || null)} | ${mdCell(act.owner ?? 'Unassigned')} | ${mdCell(formatHumanDateOrDateTime(act.dueDate))} | ${mdCell(act.resources)} | ${mdCell(lookupLabel(ACTION_STATUS_LABELS, act.status))} |`;
      }),
    );
  }

  nextStepsLines.push('', '### Follow-Up Audit Schedule', '');
  if (model.nextSteps.followUps.length === 0) {
    nextStepsLines.push('_No follow-up audits scheduled._');
  } else {
    nextStepsLines.push(
      '| Follow-Up Type | Proposed Date | Targets |',
      '| --- | --- | --- |',
      ...model.nextSteps.followUps.map((fu) => {
        const targetLabels = resolveFollowUpTargetLabels(fu);
        return `| ${mdCell(lookupLabel(SCHEDULED_AUDIT_KIND_LABELS, fu.kind))} | ${mdCell(formatHumanDateOrDateTime(fu.dueDate))} | ${mdCell(targetLabels.join(', ') || null)} |`;
      }),
    );
  }
  blocks.push(nextStepsLines.join('\n'));

  // 6. Appendix (FR-61)
  const appendixWindowStart = formatHumanDateOrDateTime(model.appendix.scope.windowStart);
  const appendixWindowEnd = formatHumanDateOrDateTime(model.appendix.scope.windowEnd);
  const appendixLines: string[] = [
    '## Appendix',
    '',
    '### Scope & Testing Window',
    '',
    `- **In Scope:** ${model.appendix.scope.inScope.length > 0 ? model.appendix.scope.inScope.map(mdInline).join('; ') : 'None recorded'}`,
    `- **Out of Scope:** ${model.appendix.scope.outOfScope.length > 0 ? model.appendix.scope.outOfScope.map(mdInline).join('; ') : 'None recorded'}`,
    `- **Testing Window:** ${
      appendixWindowStart || appendixWindowEnd
        ? `${mdInline(appendixWindowStart ?? '—')} to ${mdInline(appendixWindowEnd ?? '—')}`
        : 'Not specified'
    }`,
    '',
    '### Engagement Authorization',
    '',
  ];

  if (!model.appendix.authorization) {
    appendixLines.push('_No authorization record attached._');
  } else {
    const authDateLabel =
      formatHumanDateOrDateTime(model.appendix.authorization.date) ??
      model.appendix.authorization.date;
    appendixLines.push(
      `- **Authorized By:** ${mdInline(model.appendix.authorization.name)} (${mdInline(model.appendix.authorization.role)})`,
      `- **Authorization Date:** ${mdInline(authDateLabel)}`,
      `- **Signed Authorization Document:** ${
        model.appendix.authorization.hasSignedDocument
          ? model.appendix.authorization.documentEvidenceId
            ? `On file (\`${mdInline(model.appendix.authorization.documentEvidenceId)}\`)`
            : 'On file (internal archive)'
          : 'Not attached'
      }`,
    );
  }

  appendixLines.push(
    '',
    '### Methodology, Tools & Templates',
    '',
    `- **Methodology:** ${model.appendix.methodology ? mdInline(formatRiskMethodologyLabel(model.appendix.methodology)) : 'Template-driven structured security assessment'}`,
    `- **Tools Used:** ${model.appendix.toolsUsed.length > 0 ? model.appendix.toolsUsed.map(mdInline).join(', ') : 'None listed'}`,
    `- **Templates Used:** ${
      model.appendix.templatesUsed.length > 0
        ? model.appendix.templatesUsed
            .map((t) => `${mdInline(t.name)} (\`${mdInline(t.key)}\` v${t.version})`)
            .join(', ')
        : 'None'
    }`,
    '',
    '### Evidence Index',
    '',
  );

  if (model.appendix.evidenceIndex.length === 0) {
    appendixLines.push('_No public evidence files indexed in this report._');
  } else {
    appendixLines.push(
      '| Evidence ID | File Name | Content Type | Size | SHA-256 | Linked Item / Finding | Uploaded |',
      '| --- | --- | --- | ---: | --- | --- | --- |',
      ...model.appendix.evidenceIndex.map((ev) => {
        const linkRef =
          [ev.linkedItemKey, ev.linkedFindingCode]
            .filter((v): v is string => v !== null)
            .join(', ') || null;
        return `| \`${mdCell(ev.id)}\` | ${mdCell(ev.fileName)} | \`${mdCell(ev.contentType)}\` | ${formatByteCount(ev.size)} | \`${mdCell(ev.sha256)}\` | ${mdCell(linkRef)} | ${mdCell(formatHumanDateOrDateTime(ev.uploadedAt))} |`;
      }),
    );
  }
  blocks.push(appendixLines.join('\n'));

  return `${blocks.join('\n\n')}\n`;
}
