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
  CAP_DECISION_LABELS,
  CLASSIFICATION_LABELS,
  CONTROL_STATUS_LABELS,
  CVSS_SEVERITY_LABELS,
  DEADLINE_STATUS_LABELS,
  EVIDENCE_REQUEST_STATUS_LABELS,
  FINDING_STATUS_LABELS,
  formatByteCount,
  formatHumanDateOrDateTime,
  formatNotRepeatedChecksLabel,
  formatRatePercent,
  formatTestApproachLabel,
  IMPACT_AXIS_LABELS,
  LIKELIHOOD_AXIS_LABELS,
  OBJECTIVE_LABELS,
  OPINION_LABELS,
  PARTY_LABELS,
  resolveAttackStepEvidenceLabels,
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
  const customSuffix = item.isCustom ? ' *(Custom)*' : '';
  const noteSuffix = item.note ? ` — ${mdInline(item.note)}` : '';
  return `- ${item.icon} **${mdInline(item.itemKey)}** ${mdInline(item.title)}${customSuffix}${noteSuffix}`;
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
        lines.push(`- **Accreditation:** ${mdInline(section.accreditation)}`);
      }
      if (section.engagementType) {
        lines.push(`- **Engagement Type:** ${mdInline(section.engagementType)}`);
      }
      if (section.periodUnderReview) {
        lines.push(
          `- **Period Under Review:** ${mdInline(section.periodUnderReview.start)} to ${mdInline(section.periodUnderReview.end)}`,
        );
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
        lines.push(
          `- **Overall Opinion:** **${OPINION_LABELS[section.opinion.value]}** (\`${section.opinion.value}\`)`,
        );
        lines.push(`- **Opinion Statement:** ${mdInline(section.opinion.statement)}`);
        if (section.opinion.decidedBy) {
          lines.push(`- **Decided By:** ${mdInline(section.opinion.decidedBy)}`);
        }
        if (section.opinion.decidedAt) {
          lines.push(`- **Decision Date:** ${mdInline(section.opinion.decidedAt)}`);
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
            `| ${CLASSIFICATION_LABELS[cls]} (\`${cls}\`) | ${section.classificationCounts[cls]} |`,
        ),
      );
      return lines.join('\n');
    }

    case 'trigger_summary': {
      const lines: string[] = ['## Event Trigger Summary', ''];
      lines.push(
        `- **Trigger:** ${section.trigger ? `${TRIGGER_LABELS[section.trigger]} (\`${section.trigger}\`)` : '—'}`,
      );
      if (section.triggerDate) {
        lines.push(`- **Event Date:** ${mdInline(section.triggerDate)}`);
      }
      if (section.deadline) {
        const statusSuffix = section.deadlineStatus
          ? ` — **${DEADLINE_STATUS_LABELS[section.deadlineStatus]}** (\`${section.deadlineStatus}\`)`
          : '';
        lines.push(`- **Review Deadline:** ${mdInline(section.deadline)}${statusSuffix}`);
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
            `| ${mdCell(entry.at)} | ${mdCell(entry.description)} | ${mdCell(entry.source)} | ${mdCell(entry.evidenceIds.join(', ') || null)} |`,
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
            (req) => `| ${mdCell(req.requirement)} | ${mdCell(req.status)} | ${mdCell(req.note)} |`,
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
              `| \`${mdCell(ctrl.controlId)}\` | ${mdCell(ctrl.title)} | ${mdCell(CONTROL_STATUS_LABELS[ctrl.derivedStatus])} | ${mdCell(ctrl.overrideStatus ? CONTROL_STATUS_LABELS[ctrl.overrideStatus] : null)} | **${mdCell(CONTROL_STATUS_LABELS[ctrl.effectiveStatus])}** | ${mdCell(ctrl.mappedItemKeys.join(', ') || null)} | ${mdCell(ctrl.overrideJustification)} |`,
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
        lines.push(`- **Purpose:** ${mdInline(section.purpose)}`);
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
                `| \`${mdCell(ctrl.frameworkKey)}\` | \`${mdCell(ctrl.controlId)}\` | ${mdCell(ctrl.title)} | ${mdCell(CONTROL_STATUS_LABELS[ctrl.effectiveStatus])} |`,
            ),
          );
        }
      }
      return lines.join('\n');
    }

    case 'risk_register': {
      const lines: string[] = ['## Risk Register & Asset Inventory', ''];
      lines.push(`- **Methodology:** ${section.methodology ? mdInline(section.methodology) : '—'}`);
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
              `| \`${mdCell(entry.code)}\` | ${mdCell(entry.title)} | ${mdCell(entry.assetNames.join(', ') || null)} | ${mdCell(entry.threat)} | ${mdCell(entry.vulnerability)} | ${RISK_LEVEL_LABELS[entry.inherentLevel]} (${entry.inherentScore}) | **${RISK_LEVEL_LABELS[entry.residualLevel]} (${entry.residualScore})** | ${entry.aboveAppetite ? 'Yes' : 'No'} | ${mdCell(entry.treatment ? RISK_TREATMENT_LABELS[entry.treatment] : null)} | ${mdCell(entry.ownerName)} | ${mdCell(entry.dueDate)} | ${RISK_STATUS_LABELS[entry.status]} |`,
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
          const detailsText =
            entry.treatmentDetails ??
            (entry.acceptedBy
              ? `Accepted by ${entry.acceptedBy}${entry.acceptedAt ? ` (${entry.acceptedAt})` : ''}`
              : null);
          return `| \`${mdCell(entry.code)}\` | ${mdCell(entry.title)} | ${RISK_LEVEL_LABELS[entry.residualLevel]} (${entry.residualScore}) | ${entry.aboveAppetite ? 'Yes' : 'No'} | ${mdCell(entry.treatment ? RISK_TREATMENT_LABELS[entry.treatment] : null)} | ${mdCell(detailsText)} | ${mdCell(entry.ownerName)} | ${mdCell(entry.dueDate)} | ${RISK_STATUS_LABELS[entry.status]} |`;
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
            `| ${mdCodeSpan(item.code)} | ${mdCell(item.title)} | **${RISK_LEVEL_LABELS[item.originalRiskLevel]}** (${item.originalRiskScore}: ${item.originalLikelihood}×${item.originalImpact}) | **${RETEST_OUTCOME_LABELS[item.outcome]}** | ${mdCell(item.notes)} | ${mdCell(formatHumanDateOrDateTime(item.testedAt))} |`,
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
          `- **Risk Rating:** **${RISK_LEVEL_LABELS[f.riskLevel]}** (Score ${f.riskScore}: ${f.likelihood}×${f.impact})`,
          `- **Status:** ${FINDING_STATUS_LABELS[f.status]}`,
        ];
        if (f.classification) {
          metaLines.push(`- **Classification:** ${CLASSIFICATION_LABELS[f.classification]}`);
        }
        if (f.cvssScore !== null || f.cvssVector) {
          const sevLabel = f.cvssSeverity ? ` ${CVSS_SEVERITY_LABELS[f.cvssSeverity]}` : '';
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
          '| Campaign Type | Window | Population | Sent | Delivered | Opened | Clicked | Submitted | Reported | Delivery % | Open % | Click % | Submit % | Report % | First Report (min) |',
          '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
          ...section.campaigns.map((camp) => {
            const windowLabel =
              camp.startAt || camp.endAt ? `${camp.startAt ?? '—'} → ${camp.endAt ?? '—'}` : '—';
            return `| ${mdCell(SE_CAMPAIGN_TYPE_LABELS[camp.type])} | ${mdCell(windowLabel)} | ${camp.populationSize} | ${camp.metrics.sent} | ${camp.metrics.delivered} | ${camp.metrics.opened} | ${camp.metrics.clicked} | ${camp.metrics.submitted} | ${camp.metrics.reported} | ${formatRatePercent(camp.rates.deliveryRate)} | ${formatRatePercent(camp.rates.openRate)} | ${formatRatePercent(camp.rates.clickRate)} | ${formatRatePercent(camp.rates.submitRate)} | ${formatRatePercent(camp.rates.reportRate)} | ${mdCell(camp.metrics.minutesToFirstReport)} |`;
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
            `| \`${mdCell(plan.findingCode)}\` ${mdCell(plan.findingTitle)} | ${mdCell(plan.plannedAction)} | ${mdCell(plan.ownerName)} | ${mdCell(plan.targetDate)} | **${CAP_DECISION_LABELS[plan.decision]}** | ${mdCell(plan.decisionComment ?? plan.comment)} |`,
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
            `| ${mdCell(req.title)} | ${mdCell(req.controlRefs.join(', ') || null)} | ${mdCell(req.requestedFrom)} | ${mdCell(req.dueDate)} | ${EVIDENCE_REQUEST_STATUS_LABELS[req.status]} |`,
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

  // 1. Required FR-61 / PLAN 6.2 Title line
  blocks.push(`${model.icon} **${mdInline(model.title)}**`);

  // 2. Cover block (FR-61, FR-102)
  const coverLines: string[] = [
    '## Engagement Overview',
    '',
    `- **Organization:** ${mdInline(model.cover.organizationName)}`,
    `- **Audit ID:** \`${mdInline(model.cover.auditId)}\``,
    `- **Audit Party:** ${PARTY_LABELS[model.cover.party]} (\`${model.cover.party}\`)`,
    `- **Objectives:** ${model.cover.objectives.map((obj, idx) => `${OBJECTIVE_LABELS[obj]}${idx === 0 ? ' *(Primary)*' : ''}`).join(', ')}`,
    `- **Auditee:** ${mdInline(model.cover.auditee.name)}`,
    `- **Targets:** ${model.cover.targets
      .map(
        (t) =>
          `${mdInline(t.name)} (${TARGET_TYPE_LABELS[t.type]}${t.environment ? `, ${mdInline(t.environment)}` : ''})`,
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
      ...(model.cover.assessor.accreditation ? [mdInline(model.cover.assessor.accreditation)] : []),
      ...(model.cover.assessor.engagementType
        ? [mdInline(model.cover.assessor.engagementType)]
        : []),
    ];
    coverLines.push(`- **Independent Assessor:** ${assessorParts.join(' · ')}`);
  }
  if (model.cover.periodUnderReview) {
    coverLines.push(
      `- **Period Under Review:** ${mdInline(model.cover.periodUnderReview.start)} to ${mdInline(model.cover.periodUnderReview.end)}`,
    );
  }
  if (model.cover.contractReference) {
    coverLines.push(
      `- **Contract / Program Reference:** ${mdInline(model.cover.contractReference)}`,
    );
  }
  coverLines.push(
    `- **Publication Timestamp:** ${model.cover.publishedAt ? mdInline(model.cover.publishedAt) : 'Draft Preview'}`,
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
        ? ` · ${CLASSIFICATION_LABELS[finding.classification]}`
        : '';
      summaryLines.push(
        `- **${mdInline(finding.code)} — ${mdInline(finding.title)}** (${RISK_LEVEL_LABELS[finding.riskLevel]}, Score ${finding.riskScore} [${finding.likelihood}×${finding.impact}]${classificationBadge}, Status: ${FINDING_STATUS_LABELS[finding.status]}): ${mdInline(finding.description)}`,
      );
    }
  }

  summaryLines.push('', '### Key Recommendations', '');
  if (model.summary.keyRecommendations.length === 0) {
    summaryLines.push('_No remediation recommendations recorded._');
  } else {
    model.summary.keyRecommendations.forEach((rec, idx) => {
      summaryLines.push(`${idx + 1}. ${mdInline(rec)}`);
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
        return `| \`${mdCell(f.code)}\` | ${mdCell(f.title)} | \`${mdCell(f.areaKey)}\` | **${RISK_LEVEL_LABELS[f.riskLevel]}** (${f.riskScore}: ${f.likelihood}×${f.impact}) | ${mdCell(f.classification ? CLASSIFICATION_LABELS[f.classification] : null)} | ${mdCell(cvssText)} | ${FINDING_STATUS_LABELS[f.status]} | ${mdCell(f.linkedItemKeys.join(', ') || null)} |`;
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
        return `| \`${mdCell(f.code)}\` | ${mdCell(f.title)} | \`${mdCell(f.areaKey)}\` | **${RISK_LEVEL_LABELS[f.riskLevel]}** (${f.riskScore}: ${f.likelihood}×${f.impact}) | ${mdCell(cvssText)} | ${FINDING_STATUS_LABELS[f.status]} | ${mdCell(f.linkedItemKeys.join(', ') || null)} |`;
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
        const actionLabel = act.description ? `${act.title} — ${act.description}` : act.title;
        return `| ${mdCell(actionLabel)} | ${mdCell(act.linkedFindingCodes.join(', ') || null)} | ${mdCell(act.owner ?? 'Unassigned')} | ${mdCell(act.dueDate)} | ${mdCell(act.resources)} | ${ACTION_STATUS_LABELS[act.status]} |`;
      }),
    );
  }

  nextStepsLines.push('', '### Follow-Up Audit Schedule', '');
  if (model.nextSteps.followUps.length === 0) {
    nextStepsLines.push('_No follow-up audits scheduled._');
  } else {
    nextStepsLines.push(
      '| Follow-Up Type | Proposed Date | Target IDs |',
      '| --- | --- | --- |',
      ...model.nextSteps.followUps.map(
        (fu) =>
          `| ${SCHEDULED_AUDIT_KIND_LABELS[fu.kind]} (\`${fu.kind}\`) | ${mdCell(fu.dueDate)} | ${mdCell(fu.targetIds.join(', ') || null)} |`,
      ),
    );
  }
  blocks.push(nextStepsLines.join('\n'));

  // 6. Appendix (FR-61)
  const appendixLines: string[] = [
    '## Appendix',
    '',
    '### Scope & Testing Window',
    '',
    `- **In Scope:** ${model.appendix.scope.inScope.length > 0 ? model.appendix.scope.inScope.map(mdInline).join('; ') : 'None recorded'}`,
    `- **Out of Scope:** ${model.appendix.scope.outOfScope.length > 0 ? model.appendix.scope.outOfScope.map(mdInline).join('; ') : 'None recorded'}`,
    `- **Testing Window:** ${
      model.appendix.scope.windowStart || model.appendix.scope.windowEnd
        ? `${model.appendix.scope.windowStart ?? '—'} to ${model.appendix.scope.windowEnd ?? '—'}`
        : 'Not specified'
    }`,
    '',
    '### Engagement Authorization',
    '',
  ];

  if (!model.appendix.authorization) {
    appendixLines.push('_No authorization record attached._');
  } else {
    appendixLines.push(
      `- **Authorized By:** ${mdInline(model.appendix.authorization.name)} (${mdInline(model.appendix.authorization.role)})`,
      `- **Authorization Date:** ${mdInline(model.appendix.authorization.date)}`,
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
    `- **Methodology:** ${model.appendix.methodology ? mdInline(model.appendix.methodology) : 'Template-driven structured security assessment'}`,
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
        return `| \`${mdCell(ev.id)}\` | ${mdCell(ev.fileName)} | \`${mdCell(ev.contentType)}\` | ${formatByteCount(ev.size)} | \`${mdCell(ev.sha256)}\` | ${mdCell(linkRef)} | ${mdCell(ev.uploadedAt)} |`;
      }),
    );
  }
  blocks.push(appendixLines.join('\n'));

  return `${blocks.join('\n\n')}\n`;
}
