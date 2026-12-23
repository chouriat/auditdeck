'use client';

import {
  FindingClassificationValues,
  REPORT_SECTION_ORDER,
  riskLevel,
  RiskLevelValues,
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
} from '@auditdeck/report';

const RISK_BADGE_CLASSES: Readonly<Record<RiskLevel, string>> = Object.freeze({
  CRITICAL: 'border-rose-300 bg-rose-50 text-rose-950',
  HIGH: 'border-amber-300 bg-amber-50 text-amber-950',
  MEDIUM: 'border-yellow-400 bg-yellow-50 text-yellow-950',
  LOW: 'border-emerald-300 bg-emerald-50 text-emerald-950',
});

function RiskBadge({ level, detail }: { readonly level: RiskLevel; readonly detail?: string }) {
  const badgeClasses = RISK_BADGE_CLASSES[level] ?? 'border-slate-300 bg-slate-100 text-slate-900';
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${badgeClasses}`}
    >
      {lookupLabel(RISK_LEVEL_LABELS, level)}
      {detail ? ` (${detail})` : ''}
    </span>
  );
}

function MatrixGridTable({
  matrix,
  label,
}: {
  readonly matrix: RiskMatrix;
  readonly label: string;
}) {
  const likelihoodRows = [5, 4, 3, 2, 1] as const;
  const impactCols = [1, 2, 3, 4, 5] as const;

  return (
    <div className="overflow-x-auto">
      <table
        aria-label={label}
        className="min-w-full border-collapse border border-slate-300 text-xs"
      >
        <thead>
          <tr className="bg-slate-100 text-slate-900">
            <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-left font-bold">
              Likelihood \ Impact
            </th>
            {impactCols.map((impact) => (
              <th
                key={impact}
                scope="col"
                className="border border-slate-300 px-2.5 py-1.5 text-center font-bold"
              >
                {IMPACT_AXIS_LABELS[impact]}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {likelihoodRows.map((likelihood) => {
            const row = matrix[likelihood - 1] ?? [0, 0, 0, 0, 0];
            return (
              <tr key={likelihood}>
                <th
                  scope="row"
                  className="border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-left font-semibold text-slate-900"
                >
                  {LIKELIHOOD_AXIS_LABELS[likelihood]}
                </th>
                {impactCols.map((impact) => {
                  const count = row[impact - 1] ?? 0;
                  const lvl = riskLevel(riskScore(likelihood, impact));
                  const cellClass =
                    count === 0
                      ? 'bg-white text-slate-700'
                      : `${RISK_BADGE_CLASSES[lvl]} font-bold`;
                  return (
                    <td
                      key={impact}
                      className={`border border-slate-300 px-2.5 py-1.5 text-center ${cellClass}`}
                    >
                      {count}
                      {count > 0 ? ` (${RISK_LEVEL_LABELS[lvl]})` : ''}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ChecklistItemRow({ item }: { readonly item: ReportChecklistItemLine }) {
  return (
    <li className="flex flex-wrap items-baseline gap-1.5 border-b border-slate-200 py-1.5 text-xs text-slate-900 last:border-b-0">
      {item.icon ? <span aria-hidden="true">{item.icon}</span> : null}
      <span className="font-bold">{item.itemKey}</span>
      <span>{item.title}</span>
      <span className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold text-slate-800">
        {formatItemResultLabel(item.result)}
      </span>
      {item.isCustom ? (
        <span className="rounded border border-indigo-300 bg-indigo-50 px-1.5 py-0.5 text-[11px] font-semibold text-indigo-950">
          Custom
        </span>
      ) : null}
      {item.note ? <span className="text-slate-700">— {item.note}</span> : null}
    </li>
  );
}

function ChecklistsSectionView({ checklists }: { readonly checklists: ReportChecklistsBlock }) {
  return (
    <section
      data-testid="report-section-area_checklists"
      className="space-y-4 border-t border-slate-200 pt-5"
    >
      <div>
        <h3 className="text-base font-bold text-slate-900">Audit Checklists</h3>
        <p className="mt-1 text-xs text-slate-700">
          Overall checklist completion:{' '}
          <strong className="text-slate-900">
            {checklists.overallProgress.completed}/{checklists.overallProgress.total} (
            {checklists.overallProgress.percent}%)
          </strong>
        </p>
      </div>

      {checklists.templates.map((tpl) => (
        <div
          key={`${tpl.templateKey}-${tpl.version}`}
          className="space-y-3 rounded-lg border border-slate-200 bg-slate-50/60 p-4"
        >
          <h4 className="text-sm font-bold text-slate-900">
            Template: {tpl.templateName} (
            <code className="rounded bg-slate-200/70 px-1 py-0.5 text-xs">{tpl.templateKey}</code> v
            {tpl.version}) — {tpl.progress.completed}/{tpl.progress.total} ({tpl.progress.percent}
            %)
          </h4>

          {tpl.areas.map((area) => (
            <div key={area.areaKey} className="rounded-lg border border-slate-200 bg-white p-3.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <p className="text-xs font-bold text-slate-900">
                  Area {area.number}: {area.title} (<code>{area.areaKey}</code>)
                </p>
                {area.progress ? (
                  <span className="text-xs font-semibold text-slate-700">
                    {area.progress.completed}/{area.progress.total} · {area.progress.percent}%
                  </span>
                ) : null}
              </div>
              {area.objective.trim().length > 0 ? (
                <p className="mt-0.5 text-xs italic text-slate-700">{area.objective}</p>
              ) : null}

              {!area.hasApplicableItems ? (
                <p className="mt-2 text-xs italic text-slate-700">
                  {area.emptyStateLabel ?? 'No applicable items'}
                </p>
              ) : area.items.length === 0 && (area.notRepeatedCount ?? 0) > 0 ? (
                <p className="mt-2 text-xs italic text-slate-700">
                  {formatNotRepeatedChecksLabel(area.notRepeatedCount!)}
                </p>
              ) : area.items.length === 0 ? (
                <p className="mt-2 text-xs italic text-slate-700">
                  {area.emptyStateLabel ?? 'No applicable items'}
                </p>
              ) : (
                <ul className="mt-2">
                  {area.items.map((item) => (
                    <ChecklistItemRow key={item.itemKey} item={item} />
                  ))}
                  {(area.notRepeatedCount ?? 0) > 0 ? (
                    <li className="border-b border-slate-200 py-1.5 text-xs italic text-slate-700 last:border-b-0">
                      {formatNotRepeatedChecksLabel(area.notRepeatedCount!)}
                    </li>
                  ) : null}
                </ul>
              )}
            </div>
          ))}
        </div>
      ))}

      {checklists.customItems.length > 0 ? (
        <div className="rounded-lg border border-slate-200 bg-white p-3.5">
          <h4 className="text-sm font-bold text-slate-900">Additional Custom Audit Checks</h4>
          <ul className="mt-2">
            {checklists.customItems.map((item) => (
              <ChecklistItemRow key={item.itemKey} item={item} />
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}

function ProfileSectionView({
  section,
  evidenceFileNameById,
}: {
  readonly section: ReportSection;
  readonly evidenceFileNameById: ReadonlyMap<string, string>;
}) {
  switch (section.key) {
    case 'assessor_statement':
      return (
        <section
          data-testid="report-section-assessor_statement"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Assessor Statement &amp; Independence
          </h3>
          <ul className="space-y-1 text-xs text-slate-800">
            <li>
              <strong>Assessing Firm:</strong> {section.assessorFirm ?? '—'}
            </li>
            {section.accreditation ? (
              <li>
                <strong>Accreditation:</strong> {formatAccreditationLabel(section.accreditation)}
              </li>
            ) : null}
            {section.engagementType ? (
              <li>
                <strong>Engagement Type:</strong>{' '}
                {formatEngagementTypeLabel(section.engagementType)}
              </li>
            ) : null}
            {section.periodUnderReview ? (
              <li>
                <strong>Period Under Review:</strong>{' '}
                {formatHumanDateOrDateTime(section.periodUnderReview.start) ??
                  section.periodUnderReview.start}{' '}
                to{' '}
                {formatHumanDateOrDateTime(section.periodUnderReview.end) ??
                  section.periodUnderReview.end}
              </li>
            ) : null}
            {section.samplingMethod ? (
              <li>
                <strong>Sampling Method:</strong> {section.samplingMethod}
              </li>
            ) : null}
            {section.independenceDeclaration ? (
              <li>
                <strong>Independence Declaration:</strong> {section.independenceDeclaration}
              </li>
            ) : null}
          </ul>
        </section>
      );

    case 'opinion':
      return (
        <section
          data-testid="report-section-opinion"
          className="space-y-3 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Audit Opinion &amp; Conformity Summary
          </h3>
          {section.opinion ? (
            <div className="space-y-1 rounded-lg border border-slate-300 bg-slate-50 p-3.5 text-xs text-slate-900">
              <p>
                <strong>Overall Opinion:</strong>{' '}
                {lookupLabel(OPINION_LABELS, section.opinion.value)}
              </p>
              <p>
                <strong>Opinion Statement:</strong> {section.opinion.statement}
              </p>
              {section.opinion.decidedBy ? (
                <p>
                  <strong>Decided By:</strong> {section.opinion.decidedBy}
                </p>
              ) : null}
              {section.opinion.decidedAt ? (
                <p>
                  <strong>Decision Date:</strong>{' '}
                  {formatHumanDateOrDateTime(section.opinion.decidedAt) ??
                    section.opinion.decidedAt}
                </p>
              ) : null}
            </div>
          ) : (
            <p className="text-xs italic text-slate-700">No formal audit opinion recorded yet.</p>
          )}
          <div className="overflow-x-auto">
            <table className="min-w-full border-collapse border border-slate-300 text-xs">
              <thead>
                <tr className="bg-slate-100 text-slate-900">
                  <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-left">
                    Conformity Classification
                  </th>
                  <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-right">
                    Count
                  </th>
                </tr>
              </thead>
              <tbody>
                {FindingClassificationValues.map((cls) => (
                  <tr key={cls}>
                    <td className="border border-slate-300 px-2.5 py-1.5 text-slate-900">
                      {lookupLabel(CLASSIFICATION_LABELS, cls)}
                    </td>
                    <td className="border border-slate-300 px-2.5 py-1.5 text-right font-semibold text-slate-900">
                      {section.classificationCounts[cls]}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      );

    case 'trigger_summary':
      return (
        <section
          data-testid="report-section-trigger_summary"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Event Trigger Summary</h3>
          <ul className="space-y-1 text-xs text-slate-800">
            <li>
              <strong>Trigger:</strong>{' '}
              {section.trigger ? lookupLabel(TRIGGER_LABELS, section.trigger) : '—'}
            </li>
            {section.triggerDate ? (
              <li>
                <strong>Event Date:</strong>{' '}
                {formatHumanDateOrDateTime(section.triggerDate) ?? section.triggerDate}
              </li>
            ) : null}
            {section.deadline ? (
              <li>
                <strong>Review Deadline:</strong>{' '}
                {formatHumanDateOrDateTime(section.deadline) ?? section.deadline}
                {section.deadlineStatus
                  ? ` — ${lookupLabel(DEADLINE_STATUS_LABELS, section.deadlineStatus)}`
                  : ''}
              </li>
            ) : null}
            {section.triggerReference ? (
              <li>
                <strong>Reference:</strong> {section.triggerReference}
              </li>
            ) : null}
            {section.description ? (
              <li>
                <strong>Summary:</strong> {section.description}
              </li>
            ) : null}
          </ul>
        </section>
      );

    case 'timeline':
      return (
        <section
          data-testid="report-section-timeline"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Event &amp; Incident Timeline</h3>
          {section.entries.length === 0 ? (
            <p className="text-xs italic text-slate-700">No timeline entries recorded.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th
                      scope="col"
                      className="border border-slate-300 px-2.5 py-1.5 text-left whitespace-nowrap"
                    >
                      Timestamp (UTC)
                    </th>
                    <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-left">
                      Description
                    </th>
                    <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-left">
                      Source
                    </th>
                    <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-left">
                      Evidence IDs
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.entries.map((entry, idx) => (
                    <tr key={`${entry.at}-${idx}`}>
                      <td className="border border-slate-300 px-2.5 py-1.5 whitespace-nowrap text-slate-900">
                        {formatHumanDateOrDateTime(entry.at) ?? entry.at}
                      </td>
                      <td className="border border-slate-300 px-2.5 py-1.5 text-slate-900">
                        {entry.description}
                      </td>
                      <td className="border border-slate-300 px-2.5 py-1.5 text-slate-700">
                        {entry.source ?? '—'}
                      </td>
                      <td className="border border-slate-300 px-2.5 py-1.5 text-slate-700">
                        {entry.evidenceIds.join(', ') || '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      );

    case 'root_cause_and_lessons':
      return (
        <section
          data-testid="report-section-root_cause_and_lessons"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Root Cause &amp; Lessons Learned</h3>
          <ul className="space-y-1 text-xs text-slate-800">
            <li>
              <strong>Root Cause:</strong> {section.rootCause ?? 'Not recorded'}
            </li>
            <li>
              <strong>Lessons Learned:</strong> {section.lessonsLearned ?? 'Not recorded'}
            </li>
          </ul>
        </section>
      );

    case 'contract_requirements':
      return (
        <section
          data-testid="report-section-contract_requirements"
          className="space-y-3 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Contractual &amp; Supplier Requirements
          </h3>
          <ul className="space-y-1 text-xs text-slate-800">
            <li>
              <strong>Contract / Program Reference:</strong> {section.contractReference ?? '—'}
            </li>
            <li>
              <strong>Data Categories Shared:</strong>{' '}
              {section.dataShared.length > 0 ? section.dataShared.join(', ') : 'None specified'}
            </li>
          </ul>
          {section.contractualRequirements.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-left">
                      Contractual Requirement
                    </th>
                    <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-left">
                      Status
                    </th>
                    <th scope="col" className="border border-slate-300 px-2.5 py-1.5 text-left">
                      Notes
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.contractualRequirements.map((req, idx) => (
                    <tr key={`${req.requirement}-${idx}`}>
                      <td className="border border-slate-300 px-2.5 py-1.5 text-slate-900">
                        {req.requirement}
                      </td>
                      <td className="border border-slate-300 px-2.5 py-1.5 font-semibold whitespace-nowrap text-slate-900">
                        {lookupLabel(CONTROL_STATUS_LABELS, req.status)}
                      </td>
                      <td className="border border-slate-300 px-2.5 py-1.5 text-slate-700">
                        {req.note ?? '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      );

    case 'control_conformity':
      return (
        <section
          data-testid="report-section-control_conformity"
          className="space-y-3 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Control Conformity Table</h3>
          {section.frameworks.length === 0 ? (
            <p className="text-xs italic text-slate-700">
              No in-scope compliance frameworks recorded.
            </p>
          ) : (
            section.frameworks.map((fw) => (
              <div key={fw.frameworkKey} className="space-y-2">
                <h4 className="text-sm font-bold text-slate-900">
                  {fw.frameworkName} (<code>{fw.frameworkKey}</code>)
                </h4>
                <div className="overflow-x-auto">
                  <table className="min-w-full border-collapse border border-slate-300 text-xs">
                    <thead>
                      <tr className="bg-slate-100 text-slate-900">
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Control ID
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Control Title
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Derived Status
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Override
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Effective Status
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Mapped Items
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Justification
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {fw.controls.map((ctrl) => (
                        <tr key={ctrl.controlId}>
                          <td className="border border-slate-300 px-2 py-1.5 font-mono text-slate-900">
                            {ctrl.controlId}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                            {ctrl.title}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                            {lookupLabel(CONTROL_STATUS_LABELS, ctrl.derivedStatus)}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                            {ctrl.overrideStatus
                              ? lookupLabel(CONTROL_STATUS_LABELS, ctrl.overrideStatus)
                              : '—'}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 font-bold text-slate-900">
                            {lookupLabel(CONTROL_STATUS_LABELS, ctrl.effectiveStatus)}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 text-slate-700">
                            {ctrl.mappedItemKeys.join(', ') || '—'}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 text-slate-700">
                            {ctrl.overrideJustification ?? '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))
          )}
        </section>
      );

    case 'framework_coverage':
      return (
        <section
          data-testid="report-section-framework_coverage"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Compliance Framework Coverage</h3>
          {section.frameworks.length === 0 ? (
            <p className="text-xs italic text-slate-700">
              No framework coverage metrics available.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Framework
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      In Scope
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      Assessed
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      Met
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      Partially Met
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      Not Met
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      Not Assessed
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      Not Covered
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      Coverage
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.frameworks.map((fw) => (
                    <tr key={fw.frameworkKey}>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                        {fw.frameworkName} (<code>{fw.frameworkKey}</code>)
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right text-slate-900">
                        {fw.coverage.total}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right text-slate-900">
                        {fw.coverage.assessed}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right text-slate-900">
                        {fw.coverage.byStatus.MET}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right text-slate-900">
                        {fw.coverage.byStatus.PARTIALLY_MET}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right text-slate-900">
                        {fw.coverage.byStatus.NOT_MET}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right text-slate-900">
                        {fw.coverage.byStatus.NOT_ASSESSED}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right text-slate-900">
                        {fw.coverage.byStatus.NOT_COVERED}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right font-bold text-slate-900">
                        {fw.coverage.percent.toFixed(1)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      );

    case 'internal_readiness':
      return (
        <section
          data-testid="report-section-internal_readiness"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Internal Audit Context &amp; Readiness
          </h3>
          <ul className="space-y-1 text-xs text-slate-800">
            {section.purpose ? (
              <li>
                <strong>Purpose:</strong> {formatAuditPurposeLabel(section.purpose)}
              </li>
            ) : null}
            {section.independenceNote ? (
              <li>
                <strong>Auditor Independence:</strong> {section.independenceNote}
              </li>
            ) : null}
            {section.upcomingExternalAudit ? (
              <li>
                <strong>Target External Audit:</strong> {section.upcomingExternalAudit}
              </li>
            ) : null}
          </ul>
          {section.isReadinessAudit ? (
            <div className="space-y-2 pt-2">
              <h4 className="text-sm font-bold text-slate-900">
                External Audit Readiness — Non-Conforming Controls
              </h4>
              {section.nonConformingControls.length === 0 ? (
                <p className="text-xs italic text-slate-700">
                  All assessed framework controls currently conform.
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="min-w-full border-collapse border border-slate-300 text-xs">
                    <thead>
                      <tr className="bg-slate-100 text-slate-900">
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Framework
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Control ID
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Title
                        </th>
                        <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                          Current Status
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {section.nonConformingControls.map((ctrl) => (
                        <tr key={`${ctrl.frameworkKey}-${ctrl.controlId}`}>
                          <td className="border border-slate-300 px-2 py-1.5 font-mono text-slate-900">
                            {ctrl.frameworkKey}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 font-mono text-slate-900">
                            {ctrl.controlId}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                            {ctrl.title}
                          </td>
                          <td className="border border-slate-300 px-2 py-1.5 font-semibold text-slate-900">
                            {lookupLabel(CONTROL_STATUS_LABELS, ctrl.effectiveStatus)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          ) : null}
        </section>
      );

    case 'risk_register':
      return (
        <section
          data-testid="report-section-risk_register"
          className="space-y-3 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Risk Register &amp; Asset Inventory
          </h3>
          <ul className="space-y-1 text-xs text-slate-800">
            <li>
              <strong>Methodology:</strong>{' '}
              {section.methodology ? formatRiskMethodologyLabel(section.methodology) : '—'}
            </li>
            <li>
              <strong>Risk Appetite Threshold:</strong>{' '}
              {section.riskAppetite !== null ? `${section.riskAppetite} / 25` : '—'}
            </li>
          </ul>
          {section.entries.length === 0 ? (
            <p className="text-xs italic text-slate-700">No risk entries recorded.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Code
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Risk Title
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Assets
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Inherent
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Residual
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Above Appetite
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Treatment
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Due Date
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Status
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.entries.map((entry) => (
                    <tr key={entry.code}>
                      <td className="border border-slate-300 px-2 py-1.5 font-mono text-slate-900">
                        {entry.code}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                        {entry.title}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-700">
                        {entry.assetNames.join(', ') || '—'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5">
                        <RiskBadge
                          level={entry.inherentLevel}
                          detail={String(entry.inherentScore)}
                        />
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5">
                        <RiskBadge
                          level={entry.residualLevel}
                          detail={String(entry.residualScore)}
                        />
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 font-semibold text-slate-900">
                        {entry.aboveAppetite ? 'Yes' : 'No'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                        {entry.treatment
                          ? lookupLabel(RISK_TREATMENT_LABELS, entry.treatment)
                          : '—'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                        {formatHumanDateOrDateTime(entry.dueDate) ?? '—'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                        {lookupLabel(RISK_STATUS_LABELS, entry.status)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      );

    case 'inherent_vs_residual_matrix':
      return (
        <section
          data-testid="report-section-inherent_vs_residual_matrix"
          className="space-y-3 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Inherent vs. Residual Risk Matrices
          </h3>
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="space-y-1.5">
              <h4 className="text-sm font-bold text-slate-900">Inherent Risk Matrix (5×5)</h4>
              <MatrixGridTable matrix={section.inherent} label="Inherent Risk Matrix" />
            </div>
            <div className="space-y-1.5">
              <h4 className="text-sm font-bold text-slate-900">Residual Risk Matrix (5×5)</h4>
              <MatrixGridTable matrix={section.residual} label="Residual Risk Matrix" />
            </div>
          </div>
        </section>
      );

    case 'treatment_plan':
      return (
        <section
          data-testid="report-section-treatment_plan"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Risk Treatment Plan</h3>
          {section.entries.length === 0 ? (
            <p className="text-xs italic text-slate-700">No risk treatment entries recorded.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Code
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Risk
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Residual
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Treatment
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Plan / Acceptance
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Owner
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Due Date
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Status
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.entries.map((entry) => {
                    const acceptedAtLabel =
                      formatHumanDateOrDateTime(entry.acceptedAt) ?? entry.acceptedAt ?? null;
                    const planText =
                      entry.treatmentDetails ??
                      (entry.acceptedBy
                        ? `Accepted by ${entry.acceptedBy}${acceptedAtLabel ? ` (${acceptedAtLabel})` : ''}`
                        : null);
                    return (
                      <tr key={entry.code}>
                        <td className="border border-slate-300 px-2 py-1.5 font-mono text-slate-900">
                          {entry.code}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                          {entry.title}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5">
                          <RiskBadge
                            level={entry.residualLevel}
                            detail={String(entry.residualScore)}
                          />
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                          {entry.treatment
                            ? lookupLabel(RISK_TREATMENT_LABELS, entry.treatment)
                            : '—'}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                          {planText ?? '—'}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                          {entry.ownerName ?? '—'}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                          {formatHumanDateOrDateTime(entry.dueDate) ?? '—'}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                          {lookupLabel(RISK_STATUS_LABELS, entry.status)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      );

    case 'retest_results':
      return (
        <section
          data-testid="report-section-retest_results"
          className="space-y-3 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Re-test Results</h3>
          {section.sourceAuditTitle ? (
            <p className="text-xs text-slate-800">
              <strong>Original Audit:</strong> {section.sourceAuditTitle}
            </p>
          ) : null}
          <p className="text-xs text-slate-800">
            Total findings re-tested: <strong>{section.totals.total}</strong> —{' '}
            <strong>Fixed:</strong> {section.totals.FIXED} · <strong>Partially Fixed:</strong>{' '}
            {section.totals.PARTIALLY_FIXED} · <strong>Not Fixed:</strong>{' '}
            {section.totals.NOT_FIXED} · <strong>Not Tested:</strong> {section.totals.NOT_TESTED} ·{' '}
            <strong>Pending:</strong> {section.totals.PENDING}
          </p>
          {section.items.length === 0 ? (
            <p className="text-xs italic text-slate-700">No re-test items recorded.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Code
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Title
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Original Risk
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Result
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Notes
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Date
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.items.map((item) => (
                    <tr key={item.code}>
                      <td className="border border-slate-300 px-2 py-1.5 font-mono text-slate-900">
                        {item.code}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                        {item.title}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5">
                        <RiskBadge
                          level={item.originalRiskLevel}
                          detail={`${item.originalRiskScore}: ${item.originalLikelihood}×${item.originalImpact}`}
                        />
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 font-semibold whitespace-nowrap text-slate-900">
                        {lookupLabel(RETEST_OUTCOME_LABELS, item.outcome)}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                        {item.notes ?? '—'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                        {formatHumanDateOrDateTime(item.testedAt) ?? '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      );

    case 'engagement_overview': {
      const startLabel = formatHumanDateOrDateTime(section.windowStart);
      const endLabel = formatHumanDateOrDateTime(section.windowEnd);
      const signedDateLabel = formatHumanDateOrDateTime(section.signedDate);
      return (
        <section
          data-testid="report-section-engagement_overview"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Engagement Scope &amp; Rules of Engagement
          </h3>
          <ul className="space-y-1 text-xs text-slate-800">
            <li>
              <strong>In Scope:</strong>{' '}
              {section.inScope.length > 0
                ? section.inScope.map((entry, idx) => (
                    <span key={`${entry}-${idx}`}>
                      {idx > 0 ? '; ' : ''}
                      <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-xs text-slate-900">
                        {entry}
                      </code>
                    </span>
                  ))
                : 'None recorded'}
            </li>
            <li>
              <strong>Out of Scope:</strong>{' '}
              {section.outOfScope.length > 0
                ? section.outOfScope.map((entry, idx) => (
                    <span key={`${entry}-${idx}`}>
                      {idx > 0 ? '; ' : ''}
                      <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-xs text-slate-900">
                        {entry}
                      </code>
                    </span>
                  ))
                : 'None recorded'}
            </li>
            <li>
              <strong>Testing Dates:</strong>{' '}
              {startLabel || endLabel
                ? `${startLabel ?? '—'} to ${endLabel ?? '—'}`
                : 'Not specified'}
            </li>
            <li>
              <strong>Testing Approach:</strong> {formatTestApproachLabel(section.testApproach)}
            </li>
            {section.testingWindows ? (
              <li>
                <strong>Testing Windows:</strong> {section.testingWindows}
              </li>
            ) : null}
            <li>
              <strong>Allowed Techniques:</strong>{' '}
              {section.allowedTechniques.length > 0
                ? section.allowedTechniques.join('; ')
                : 'None recorded'}
            </li>
            <li>
              <strong>Forbidden Techniques:</strong>{' '}
              {section.forbiddenTechniques.length > 0
                ? section.forbiddenTechniques.join('; ')
                : 'None specified'}
            </li>
            <li>
              <strong>Authorized Source IPs:</strong>{' '}
              {section.sourceIps.length > 0
                ? section.sourceIps.map((ip, idx) => (
                    <span key={`${ip}-${idx}`}>
                      {idx > 0 ? ', ' : ''}
                      <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-xs text-slate-900">
                        {ip}
                      </code>
                    </span>
                  ))
                : 'None specified'}
            </li>
            <li>
              <strong>Automated Scanning:</strong>{' '}
              {(() => {
                const automatedScanning = describeAutomatedScanning(section.automatedScanning);
                if (automatedScanning === null) {
                  return AUTOMATED_SCANNING_NOT_PERMITTED_TEXT;
                }
                return (
                  <ul className="mt-1 list-disc space-y-1 pl-5">
                    <li>
                      <strong>Permitted Scans:</strong>{' '}
                      {automatedScanning.kinds
                        .map((kind) =>
                          kind.description.length > 0
                            ? `${kind.label} — ${kind.description}`
                            : kind.label,
                        )
                        .join('; ')}
                    </li>
                    <li>
                      <strong>Maximum Request Rate:</strong> {automatedScanning.rateText}
                    </li>
                    <li>
                      <strong>Permitted Hours:</strong> {automatedScanning.hoursText}
                    </li>
                  </ul>
                );
              })()}
            </li>
            <li>
              <strong>Data Handling &amp; Destruction:</strong>{' '}
              {section.dataHandling ?? 'Not recorded'}
            </li>
            {section.thirdPartyPermission ? (
              <li>
                <strong>Third-Party Permission:</strong> {section.thirdPartyPermission}
              </li>
            ) : null}
            {section.stopConditions ? (
              <li>
                <strong>Stop Conditions:</strong> {section.stopConditions}
              </li>
            ) : null}
            <li>
              <strong>Rules of Engagement Sign-Off:</strong>{' '}
              {section.signedBy
                ? `${section.signedBy}${signedDateLabel ? ` (${signedDateLabel})` : ''}`
                : 'Unsigned'}
            </li>
          </ul>
        </section>
      );
    }

    case 'attack_narrative':
      return (
        <section
          data-testid="report-section-attack_narrative"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Penetration Test Attack Narrative</h3>
          {section.testApproach ? (
            <p className="text-xs text-slate-800">
              <strong>Testing Approach:</strong> {formatTestApproachLabel(section.testApproach)}
            </p>
          ) : null}
          {section.steps.length === 0 ? (
            <p className="text-xs italic text-slate-700">No attack narrative steps recorded.</p>
          ) : (
            <ol className="list-decimal space-y-2 pl-5 text-xs text-slate-900">
              {section.steps.map((step) => {
                const findingCodes = step.findingCodes ?? [];
                const evidenceLabels = resolveAttackStepEvidenceLabels(step, evidenceFileNameById);
                const formattedAt = formatHumanDateOrDateTime(step.at);
                return (
                  <li key={step.order} className="leading-relaxed">
                    {formattedAt ? (
                      <>
                        <strong className="font-semibold text-slate-900">{formattedAt}</strong>
                        {' — '}
                      </>
                    ) : null}
                    <span>{step.description}</span>
                    {findingCodes.length > 0 ? (
                      <span className="ml-1.5 inline-flex flex-wrap items-center gap-1 text-slate-700">
                        <span>(Linked findings:</span>
                        {findingCodes.map((code) => (
                          <code
                            key={code}
                            className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-slate-900"
                          >
                            {code}
                          </code>
                        ))}
                        <span>)</span>
                      </span>
                    ) : null}
                    {evidenceLabels.length > 0 ? (
                      <span className="ml-1.5 text-slate-700">
                        (Evidence: {evidenceLabels.join(', ')})
                      </span>
                    ) : null}
                  </li>
                );
              })}
            </ol>
          )}
        </section>
      );

    case 'finding_details': {
      const findings = section.findings ?? [];
      return (
        <section
          data-testid="report-section-finding_details"
          className="space-y-4 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Finding Details</h3>
          {findings.length === 0 ? (
            <p className="text-xs italic text-slate-700">No reportable findings recorded.</p>
          ) : (
            findings.map((f) => {
              const locations = f.affectedLocations ?? [];
              const evidenceNames = f.evidenceFileNames ?? [];
              const refs = f.references ?? [];
              const linkedKeys = f.linkedItemKeys ?? [];

              return (
                <article
                  key={f.code}
                  data-testid={`report-finding-detail-${f.code}`}
                  className="space-y-3 rounded-lg border border-slate-300 bg-white p-4"
                >
                  <div className="space-y-2 border-b border-slate-200 pb-3">
                    <h4 className="text-sm font-bold break-words [overflow-wrap:anywhere] text-slate-900">
                      {f.code}: {f.title}
                    </h4>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-800">
                      <RiskBadge
                        level={f.riskLevel}
                        detail={`Score ${f.riskScore}: ${f.likelihood}×${f.impact}`}
                      />
                      <span className="rounded-full border border-slate-300 bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-800">
                        {lookupLabel(FINDING_STATUS_LABELS, f.status)}
                      </span>
                      {f.classification ? (
                        <span className="rounded-full border border-slate-300 bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-800">
                          {lookupLabel(CLASSIFICATION_LABELS, f.classification)}
                        </span>
                      ) : null}
                      {f.cvssScore !== null || f.cvssVector ? (
                        <span>
                          <strong>CVSS 4.0:</strong>{' '}
                          {f.cvssScore !== null
                            ? `${f.cvssScore.toFixed(1)}${f.cvssSeverity ? ` ${lookupLabel(CVSS_SEVERITY_LABELS, f.cvssSeverity)}` : ''}`
                            : 'Recorded'}
                          {f.cvssVector ? (
                            <>
                              {' '}
                              (
                              <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11px]">
                                {f.cvssVector}
                              </code>
                              )
                            </>
                          ) : null}
                        </span>
                      ) : null}
                      {f.cweId ? (
                        <span>
                          <strong>CWE:</strong>{' '}
                          <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11px]">
                            {f.cweId}
                          </code>
                        </span>
                      ) : null}
                      <span>
                        <strong>Area:</strong>{' '}
                        <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11px]">
                          {f.areaKey}
                        </code>
                      </span>
                      {linkedKeys.length > 0 ? (
                        <span>
                          <strong>Checks:</strong> {linkedKeys.join(', ')}
                        </span>
                      ) : null}
                    </div>

                    {f.affectedAsset ? (
                      <p className="text-xs text-slate-800">
                        <strong>Affected Asset:</strong>{' '}
                        <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-900">
                          {f.affectedAsset}
                        </code>
                      </p>
                    ) : null}

                    {locations.length > 0 ? (
                      <div className="space-y-1">
                        <p className="text-xs font-semibold text-slate-900">Affected Locations</p>
                        <ul className="list-disc space-y-1 pl-5 text-xs text-slate-900">
                          {locations.map((loc, idx) => (
                            <li key={`${loc.url}-${idx}`}>
                              <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-900 break-all">
                                {loc.method ? `${loc.method} ${loc.url}` : loc.url}
                              </code>
                              {loc.parameter ? (
                                <span className="ml-1.5 text-slate-700">
                                  (parameter:{' '}
                                  <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-xs text-slate-900">
                                    {loc.parameter}
                                  </code>
                                  )
                                </span>
                              ) : null}
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                  </div>

                  <div className="space-y-1">
                    <p className="text-xs font-bold text-slate-900">Description</p>
                    <div className="space-y-1.5 text-xs leading-relaxed text-slate-900">
                      {splitRichParagraphs(f.description).map((p, idx) => (
                        <p
                          key={`${idx}-${p.slice(0, 20)}`}
                          className="whitespace-pre-line break-words [overflow-wrap:anywhere]"
                        >
                          {p}
                        </p>
                      ))}
                    </div>
                  </div>

                  {f.stepsToReproduce ? (
                    <div className="space-y-1">
                      <p className="text-xs font-bold text-slate-900">Steps to Reproduce</p>
                      <pre className="rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-slate-900">
                        {f.stepsToReproduce}
                      </pre>
                    </div>
                  ) : null}

                  {f.proofRequest ? (
                    <div className="space-y-1">
                      <p className="text-xs font-bold text-slate-900">HTTP Request Proof</p>
                      <pre className="rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-slate-900">
                        {f.proofRequest}
                      </pre>
                    </div>
                  ) : null}

                  {f.proofResponse ? (
                    <div className="space-y-1">
                      <p className="text-xs font-bold text-slate-900">HTTP Response Proof</p>
                      <pre className="rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-slate-900">
                        {f.proofResponse}
                      </pre>
                    </div>
                  ) : null}

                  {evidenceNames.length > 0 ? (
                    <div className="space-y-1">
                      <p className="text-xs font-bold text-slate-900">Supporting Evidence Files</p>
                      <ul className="list-disc space-y-1 pl-5 text-xs text-slate-900">
                        {evidenceNames.map((name, idx) => (
                          <li key={`${name}-${idx}`}>
                            <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">
                              {name}
                            </code>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}

                  <div className="space-y-1">
                    <p className="text-xs font-bold text-slate-900">Remediation</p>
                    {f.remediation ? (
                      <div className="space-y-1.5 text-xs leading-relaxed text-slate-900">
                        {splitRichParagraphs(f.remediation).map((p, idx) => (
                          <p
                            key={`${idx}-${p.slice(0, 20)}`}
                            className="whitespace-pre-line break-words [overflow-wrap:anywhere]"
                          >
                            {p}
                          </p>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs italic text-slate-700">
                        No remediation guidance recorded.
                      </p>
                    )}
                  </div>

                  {refs.length > 0 ? (
                    <div className="space-y-1">
                      <p className="text-xs font-bold text-slate-900">References</p>
                      <ul className="list-disc space-y-0.5 pl-5 text-xs text-slate-800">
                        {refs.map((ref, idx) => (
                          <li key={`${ref}-${idx}`}>{ref}</li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </article>
              );
            })
          )}
        </section>
      );
    }

    case 'social_engineering_results':
      return (
        <section
          data-testid="report-section-social_engineering_results"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Social Engineering Campaign Results (Aggregate Only)
          </h3>
          {section.campaigns.length === 0 ? (
            <p className="text-xs italic text-slate-700">
              No social engineering campaigns recorded.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Campaign
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Window
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap"
                    >
                      Population
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap"
                    >
                      Sent
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap"
                    >
                      Delivered
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap"
                    >
                      Opened
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap"
                    >
                      Clicked
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap"
                    >
                      Submitted
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap"
                    >
                      Reported
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap"
                    >
                      First Report
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.campaigns.map((camp, idx) => {
                    const startLabel = formatHumanDateOrDateTime(camp.startAt);
                    const endLabel = formatHumanDateOrDateTime(camp.endAt);
                    const windowLabel =
                      startLabel || endLabel ? `${startLabel ?? '—'} → ${endLabel ?? '—'}` : '—';
                    return (
                      <tr key={`${camp.type}-${idx}`}>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                          {lookupLabel(SE_CAMPAIGN_TYPE_LABELS, camp.type)}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                          {windowLabel}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap text-slate-900">
                          {camp.populationSize}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap text-slate-900">
                          {camp.metrics.sent}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap text-slate-900">
                          {camp.metrics.delivered} ({formatRatePercent(camp.rates.deliveryRate)})
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap text-slate-900">
                          {camp.metrics.opened} ({formatRatePercent(camp.rates.openRate)})
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-right font-semibold whitespace-nowrap text-slate-900">
                          {camp.metrics.clicked} ({formatRatePercent(camp.rates.clickRate)})
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap text-slate-900">
                          {camp.metrics.submitted} ({formatRatePercent(camp.rates.submitRate)})
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-right font-semibold whitespace-nowrap text-slate-900">
                          {camp.metrics.reported} ({formatRatePercent(camp.rates.reportRate)})
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap text-slate-800">
                          {camp.metrics.minutesToFirstReport !== null
                            ? `${camp.metrics.minutesToFirstReport} min`
                            : '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <p className="rounded border-l-4 border-slate-500 bg-slate-50 px-3 py-1.5 text-xs text-slate-700">
            {section.footnote}
          </p>
        </section>
      );

    case 'area_checklists':
      return (
        <ChecklistsSectionView
          checklists={{
            overallProgress: section.overallProgress,
            templates: section.templates,
            customItems: section.customItems,
          }}
        />
      );

    case 'scan_coverage':
      return (
        <section
          data-testid="report-section-scan_coverage"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Configuration Baselines &amp; Tool Coverage
          </h3>
          <ul className="space-y-1 text-xs text-slate-800">
            <li>
              <strong>Configuration Baselines:</strong>{' '}
              {section.baselines.length > 0 ? section.baselines.join(', ') : 'None specified'}
            </li>
            <li>
              <strong>Assessment Tools Used:</strong>{' '}
              {section.toolsUsed.length > 0 ? section.toolsUsed.join(', ') : 'None specified'}
            </li>
            {section.notes ? (
              <li>
                <strong>Coverage Notes:</strong> {section.notes}
              </li>
            ) : null}
          </ul>
        </section>
      );

    case 'corrective_action_plan':
      return (
        <section
          data-testid="report-section-corrective_action_plan"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">
            Supplier Corrective Action Plans (CAP)
          </h3>
          {section.plans.length === 0 ? (
            <p className="text-xs italic text-slate-700">No corrective action plans submitted.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Finding
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Planned Action
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Responsible Owner
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Target Date
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Decision
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.plans.map((plan, idx) => (
                    <tr key={`${plan.findingCode}-${idx}`}>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                        <code>{plan.findingCode}</code> {plan.findingTitle}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                        {plan.plannedAction}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                        {plan.ownerName}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                        {formatHumanDateOrDateTime(plan.targetDate) ?? plan.targetDate}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 font-semibold whitespace-nowrap text-slate-900">
                        {lookupLabel(CAP_DECISION_LABELS, plan.decision)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      );

    case 'evidence_request_status':
      return (
        <section
          data-testid="report-section-evidence_request_status"
          className="space-y-2 border-t border-slate-200 pt-5"
        >
          <h3 className="text-base font-bold text-slate-900">Client Evidence Request Status</h3>
          <p className="text-xs text-slate-800">
            Summary: <strong>{section.summary.total}</strong> total (
            <strong>{section.summary.accepted}</strong> accepted,{' '}
            <strong>{section.summary.provided}</strong> provided,{' '}
            <strong>{section.summary.requested}</strong> pending,{' '}
            <strong>{section.summary.rejected}</strong> rejected)
          </p>
          {section.requests.length === 0 ? (
            <p className="text-xs italic text-slate-700">No evidence requests recorded.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Evidence Request
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Mapped Controls
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Requested From
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Due Date
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Status
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {section.requests.map((req, idx) => (
                    <tr key={`${req.title}-${idx}`}>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                        {req.title}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-700">
                        {req.controlRefs.join(', ') || '—'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                        {req.requestedFrom ?? '—'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                        {formatHumanDateOrDateTime(req.dueDate) ?? '—'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 font-semibold whitespace-nowrap text-slate-900">
                        {lookupLabel(EVIDENCE_REQUEST_STATUS_LABELS, req.status)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      );
  }
}

export function ReportModelDocumentView({ model }: { readonly model: ReportModel }) {
  const hasAreaChecklistsSection = model.sections.some((s) => s.key === 'area_checklists');
  const checklistsRank = REPORT_SECTION_ORDER.indexOf('area_checklists');
  const orderedNodes: React.ReactNode[] = [];
  let checklistsInserted = hasAreaChecklistsSection;

  const evidenceFileNameById = new Map<string, string>(
    (model.appendix?.evidenceIndex ?? []).map((ev) => [ev.id, ev.fileName] as const),
  );

  for (const section of model.sections) {
    const rank = REPORT_SECTION_ORDER.indexOf(section.key);
    if (!checklistsInserted && rank > checklistsRank) {
      orderedNodes.push(
        <ChecklistsSectionView key="__mandatory_checklists__" checklists={model.checklists} />,
      );
      checklistsInserted = true;
    }
    orderedNodes.push(
      <ProfileSectionView
        key={section.key}
        section={section}
        evidenceFileNameById={evidenceFileNameById}
      />,
    );
  }
  if (!checklistsInserted) {
    orderedNodes.push(
      <ChecklistsSectionView key="__mandatory_checklists__" checklists={model.checklists} />,
    );
  }

  const summaryFirst = model.summaryPosition === 'FIRST';
  const showClassification =
    model.cover.findingScheme === 'CONFORMITY' ||
    model.summary.findings.some((f) => f.classification !== null);

  const overviewParagraphs = model.summary.overview
    ? summaryFirst
      ? splitRichParagraphs(model.summary.overview)
      : model.summary.overview
          .split(/\n\s*\n/)
          .map((paragraph) => paragraph.trim())
          .filter((paragraph) => paragraph.length > 0)
    : [];

  const overviewNode =
    overviewParagraphs.length > 0 ? (
      <div data-testid="report-summary-overview" className="space-y-2 text-sm text-slate-900">
        {overviewParagraphs.map((paragraph, idx) => (
          <p
            key={`${idx}-${paragraph.slice(0, 24)}`}
            className={
              summaryFirst ? 'whitespace-pre-line break-words [overflow-wrap:anywhere]' : undefined
            }
          >
            {paragraph}
          </p>
        ))}
      </div>
    ) : null;

  const totalsNode = (
    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-800">
      <span>
        Total reportable findings: <strong>{model.summary.totalFindings}</strong> (
        <strong>{model.summary.openFindings}</strong> open)
      </span>
      {RiskLevelValues.map((lvl) => (
        <RiskBadge
          key={lvl}
          level={lvl}
          detail={`${model.summary.countsByRiskLevel[lvl]} total / ${model.summary.openCountsByRiskLevel[lvl]} open`}
        />
      ))}
    </div>
  );

  const summarySectionNode = (
    <section
      data-testid="report-section-audit-summary"
      data-summary-position={summaryFirst ? 'FIRST' : 'AFTER_SECTIONS'}
      className="space-y-4 border-t border-slate-200 pt-5"
    >
      <h3 className="text-base font-bold text-slate-900">
        {summaryFirst ? 'Executive Summary' : 'Audit Summary'}
      </h3>
      {summaryFirst ? (
        <>
          {overviewNode}
          {totalsNode}
        </>
      ) : (
        <>
          {totalsNode}
          {overviewNode}
        </>
      )}

      <div className="space-y-1.5">
        <h4 className="text-sm font-bold text-slate-900">Most Critical Vulnerabilities</h4>
        {model.summary.topFindings.length === 0 ? (
          <p className="text-xs italic text-slate-700">No reportable findings recorded.</p>
        ) : (
          <ul className="list-disc space-y-1.5 pl-5 text-xs text-slate-900">
            {model.summary.topFindings.map((f) => (
              <li key={f.code}>
                <strong>
                  {f.code} — {f.title}
                </strong>{' '}
                <RiskBadge
                  level={f.riskLevel}
                  detail={`${f.riskScore}: ${f.likelihood}×${f.impact}`}
                />{' '}
                <span className="text-slate-700">
                  ({lookupLabel(FINDING_STATUS_LABELS, f.status)}):
                </span>{' '}
                {f.description}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="space-y-1.5">
        <h4 className="text-sm font-bold text-slate-900">Key Recommendations</h4>
        {model.summary.keyRecommendations.length === 0 ? (
          <p className="text-xs italic text-slate-700">No remediation recommendations recorded.</p>
        ) : (
          <ol className="list-decimal space-y-2 pl-5 text-xs text-slate-900">
            {model.summary.keyRecommendations.map((rec, idx) => {
              const codes = resolveKeyRecommendationFindingCodes(model.summary, idx, rec);
              const paragraphs = splitRichParagraphs(rec);
              const effectiveParagraphs = paragraphs.length > 0 ? paragraphs : [rec];
              return (
                <li key={`${idx}-${rec.slice(0, 24)}`} className="space-y-1.5 leading-relaxed">
                  {effectiveParagraphs.map((paragraph, pIdx) => (
                    <p
                      key={`${pIdx}-${paragraph.slice(0, 20)}`}
                      className="whitespace-pre-line break-words [overflow-wrap:anywhere]"
                    >
                      {pIdx === 0 && codes.length > 0 ? (
                        <strong>{codes.join(', ')}: </strong>
                      ) : null}
                      {paragraph}
                    </p>
                  ))}
                </li>
              );
            })}
          </ol>
        )}
      </div>

      <div className="space-y-1.5">
        <h4 className="text-sm font-bold text-slate-900">
          Risk Assessment Matrix (Open Findings, 5×5)
        </h4>
        <MatrixGridTable
          matrix={model.summary.riskMatrix}
          label="Open Findings Risk Assessment Matrix"
        />
      </div>

      <div className="space-y-1.5">
        <h4 className="text-sm font-bold text-slate-900">Findings Register</h4>
        {model.summary.findings.length === 0 ? (
          <p className="text-xs italic text-slate-700">No findings recorded.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full border-collapse border border-slate-300 text-xs">
              <thead>
                <tr className="bg-slate-100 text-slate-900">
                  <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                    Code
                  </th>
                  <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                    Title
                  </th>
                  <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                    Area
                  </th>
                  <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                    Risk (L×I)
                  </th>
                  {showClassification ? (
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Classification
                    </th>
                  ) : null}
                  <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                    Status
                  </th>
                  <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                    Linked Items
                  </th>
                </tr>
              </thead>
              <tbody>
                {model.summary.findings.map((f) => (
                  <tr key={f.code}>
                    <td className="border border-slate-300 px-2 py-1.5 font-mono whitespace-nowrap text-slate-900">
                      {f.code}
                    </td>
                    <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                      {f.title}
                    </td>
                    <td className="border border-slate-300 px-2 py-1.5 font-mono whitespace-nowrap text-slate-800">
                      {f.areaKey}
                    </td>
                    <td className="border border-slate-300 px-2 py-1.5">
                      <RiskBadge
                        level={f.riskLevel}
                        detail={`${f.riskScore}: ${f.likelihood}×${f.impact}`}
                      />
                    </td>
                    {showClassification ? (
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                        {f.classification
                          ? lookupLabel(CLASSIFICATION_LABELS, f.classification)
                          : '—'}
                      </td>
                    ) : null}
                    <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                      {lookupLabel(FINDING_STATUS_LABELS, f.status)}
                    </td>
                    <td className="border border-slate-300 px-2 py-1.5 text-slate-700">
                      {f.linkedItemKeys.join(', ') || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );

  const appendixWindowStart = formatHumanDateOrDateTime(model.appendix.scope.windowStart);
  const appendixWindowEnd = formatHumanDateOrDateTime(model.appendix.scope.windowEnd);

  return (
    <article
      aria-label="Formatted audit report preview"
      data-testid="report-formatted-preview"
      className="space-y-6 rounded-xl border border-slate-300 bg-white p-6 shadow-xs"
    >
      {/* Title & Cover */}
      <header className="space-y-4 border-b-2 border-slate-900 pb-5">
        <h3 data-testid="report-preview-title" className="text-xl font-bold text-slate-900">
          <span aria-hidden="true">{model.icon} </span>
          {formatDisplayReportTitle(model.title)}
        </h3>

        <dl className="grid gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <dt className="font-bold uppercase tracking-wide text-slate-700">Organization</dt>
            <dd className="mt-0.5 text-slate-900">{model.cover.organizationName}</dd>
          </div>
          <div>
            <dt className="font-bold uppercase tracking-wide text-slate-700">Audit Party</dt>
            <dd className="mt-0.5 text-slate-900">
              {lookupLabel(PARTY_LABELS, model.cover.party)}
            </dd>
          </div>
          <div>
            <dt className="font-bold uppercase tracking-wide text-slate-700">Objectives</dt>
            <dd className="mt-0.5 text-slate-900">
              {model.cover.objectives.map((o) => lookupLabel(OBJECTIVE_LABELS, o)).join(', ')}
            </dd>
          </div>
          <div>
            <dt className="font-bold uppercase tracking-wide text-slate-700">Auditee</dt>
            <dd className="mt-0.5 text-slate-900">{model.cover.auditee.name}</dd>
          </div>
          <div>
            <dt className="font-bold uppercase tracking-wide text-slate-700">Targets</dt>
            <dd className="mt-0.5 text-slate-900">
              {model.cover.targets
                .map(
                  (t) =>
                    `${t.name} (${lookupLabel(TARGET_TYPE_LABELS, t.type)}${t.environment ? `, ${t.environment}` : ''})`,
                )
                .join('; ')}
            </dd>
          </div>
          <div>
            <dt className="font-bold uppercase tracking-wide text-slate-700">Publication</dt>
            <dd className="mt-0.5 text-slate-900">
              {formatHumanDateOrDateTime(model.cover.publishedAt) ?? 'Draft Preview'}
            </dd>
          </div>
          {model.cover.leadAuditor ? (
            <div>
              <dt className="font-bold uppercase tracking-wide text-slate-700">Lead Auditor</dt>
              <dd className="mt-0.5 text-slate-900">{model.cover.leadAuditor}</dd>
            </div>
          ) : null}
          {model.cover.assessor ? (
            <div>
              <dt className="font-bold uppercase tracking-wide text-slate-700">
                Independent Assessor
              </dt>
              <dd className="mt-0.5 text-slate-900">
                {[
                  model.cover.assessor.firm,
                  ...(model.cover.assessor.accreditation
                    ? [formatAccreditationLabel(model.cover.assessor.accreditation)]
                    : []),
                  ...(model.cover.assessor.engagementType
                    ? [formatEngagementTypeLabel(model.cover.assessor.engagementType)]
                    : []),
                ].join(' · ')}
              </dd>
            </div>
          ) : null}
          {model.cover.periodUnderReview ? (
            <div>
              <dt className="font-bold uppercase tracking-wide text-slate-700">
                Period Under Review
              </dt>
              <dd className="mt-0.5 text-slate-900">
                {formatHumanDateOrDateTime(model.cover.periodUnderReview.start) ??
                  model.cover.periodUnderReview.start}{' '}
                to{' '}
                {formatHumanDateOrDateTime(model.cover.periodUnderReview.end) ??
                  model.cover.periodUnderReview.end}
              </dd>
            </div>
          ) : null}
        </dl>
      </header>

      {summaryFirst ? (
        <>
          {summarySectionNode}
          {orderedNodes}
        </>
      ) : (
        <>
          {orderedNodes}
          {summarySectionNode}
        </>
      )}

      {/* Next Steps */}
      <section
        data-testid="report-section-next-steps"
        className="space-y-4 border-t border-slate-200 pt-5"
      >
        <h3 className="text-base font-bold text-slate-900">Next Steps</h3>
        <div className="space-y-1.5">
          <h4 className="text-sm font-bold text-slate-900">Remediation Action Plan</h4>
          {model.nextSteps.actions.length === 0 ? (
            <p className="text-xs italic text-slate-700">No remediation actions recorded.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th
                      scope="col"
                      className="w-[32%] border border-slate-300 px-2 py-1.5 text-left"
                    >
                      Action
                    </th>
                    <th
                      scope="col"
                      className="min-w-[5.5rem] border border-slate-300 px-2 py-1.5 text-left"
                    >
                      Linked Findings
                    </th>
                    <th
                      scope="col"
                      className="w-[15%] min-w-[6.5rem] border border-slate-300 px-2 py-1.5 text-left"
                    >
                      Responsible Party
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Timeline (Due Date)
                    </th>
                    <th
                      scope="col"
                      className="w-[15%] min-w-[6.5rem] border border-slate-300 px-2 py-1.5 text-left"
                    >
                      Required Resources
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Status
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {model.nextSteps.actions.map((act, idx) => {
                    const descParagraphs = splitRichParagraphs(act.description);
                    return (
                      <tr key={`${act.title}-${idx}`}>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                          <div className="font-bold break-words [overflow-wrap:anywhere]">
                            {act.title}
                          </div>
                          {descParagraphs.map((paragraph, pIdx) => (
                            <p
                              key={`${pIdx}-${paragraph.slice(0, 20)}`}
                              className="mt-1 whitespace-pre-line break-words [overflow-wrap:anywhere] text-slate-800"
                            >
                              {paragraph}
                            </p>
                          ))}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-700">
                          {act.linkedFindingCodes.length > 0
                            ? act.linkedFindingCodes.map((code, cIdx) => (
                                <span key={`${code}-${cIdx}`}>
                                  {cIdx > 0 ? ', ' : ''}
                                  <span className="whitespace-nowrap">{code}</span>
                                </span>
                              ))
                            : '—'}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 break-words [overflow-wrap:anywhere] text-slate-800">
                          {act.owner ?? 'Unassigned'}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                          {formatHumanDateOrDateTime(act.dueDate) ?? act.dueDate}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 break-words [overflow-wrap:anywhere] text-slate-700">
                          {act.resources ?? '—'}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 font-semibold whitespace-nowrap text-slate-900">
                          {lookupLabel(ACTION_STATUS_LABELS, act.status)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="space-y-1.5">
          <h4 className="text-sm font-bold text-slate-900">Follow-Up Audit Schedule</h4>
          {model.nextSteps.followUps.length === 0 ? (
            <p className="text-xs italic text-slate-700">No follow-up audits scheduled.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Follow-Up Type
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Proposed Date
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Targets
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {model.nextSteps.followUps.map((fu, idx) => {
                    const targetLabels = resolveFollowUpTargetLabels(fu);
                    return (
                      <tr key={`${fu.kind}-${idx}`}>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                          {lookupLabel(SCHEDULED_AUDIT_KIND_LABELS, fu.kind)}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                          {formatHumanDateOrDateTime(fu.dueDate) ?? fu.dueDate}
                        </td>
                        <td className="border border-slate-300 px-2 py-1.5 text-slate-800">
                          {targetLabels.join(', ') || '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* Appendix */}
      <section
        data-testid="report-section-appendix"
        className="space-y-3 border-t border-slate-200 pt-5"
      >
        <h3 className="text-base font-bold text-slate-900">Appendix</h3>
        <ul className="space-y-1 text-xs text-slate-800">
          <li>
            <strong>In Scope:</strong>{' '}
            {model.appendix.scope.inScope.length > 0
              ? model.appendix.scope.inScope.join('; ')
              : 'None recorded'}
          </li>
          <li>
            <strong>Out of Scope:</strong>{' '}
            {model.appendix.scope.outOfScope.length > 0
              ? model.appendix.scope.outOfScope.join('; ')
              : 'None recorded'}
          </li>
          <li>
            <strong>Testing Window:</strong>{' '}
            {appendixWindowStart || appendixWindowEnd
              ? `${appendixWindowStart ?? '—'} to ${appendixWindowEnd ?? '—'}`
              : 'Not specified'}
          </li>
          <li>
            <strong>Authorization:</strong>{' '}
            {model.appendix.authorization
              ? `${model.appendix.authorization.name} (${model.appendix.authorization.role}) on ${formatHumanDateOrDateTime(model.appendix.authorization.date) ?? model.appendix.authorization.date}`
              : 'No authorization record attached'}
          </li>
          <li>
            <strong>Methodology:</strong>{' '}
            {model.appendix.methodology
              ? formatRiskMethodologyLabel(model.appendix.methodology)
              : 'Template-driven structured security assessment'}
          </li>
          <li>
            <strong>Templates Used:</strong>{' '}
            {model.appendix.templatesUsed
              .map((t) => `${t.name} (${t.key} v${t.version})`)
              .join(', ') || 'None'}
          </li>
        </ul>

        <div className="space-y-1.5">
          <h4 className="text-sm font-bold text-slate-900">
            Evidence Index ({model.appendix.evidenceIndex.length})
          </h4>
          {model.appendix.evidenceIndex.length === 0 ? (
            <p className="text-xs italic text-slate-700">
              No public evidence files indexed in this report.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full border-collapse border border-slate-300 text-xs">
                <thead>
                  <tr className="bg-slate-100 text-slate-900">
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      File Name
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Type
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-right">
                      Size
                    </th>
                    <th scope="col" className="border border-slate-300 px-2 py-1.5 text-left">
                      Linked Ref
                    </th>
                    <th
                      scope="col"
                      className="border border-slate-300 px-2 py-1.5 text-left whitespace-nowrap"
                    >
                      Uploaded
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {model.appendix.evidenceIndex.map((ev) => (
                    <tr key={ev.id}>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-900">
                        {ev.fileName}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 font-mono text-slate-700">
                        {ev.contentType}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-right whitespace-nowrap text-slate-800">
                        {formatByteCount(ev.size)}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 text-slate-700">
                        {[ev.linkedItemKey, ev.linkedFindingCode]
                          .filter((v): v is string => v !== null)
                          .join(', ') || '—'}
                      </td>
                      <td className="border border-slate-300 px-2 py-1.5 whitespace-nowrap text-slate-800">
                        {formatHumanDateOrDateTime(ev.uploadedAt) ?? ev.uploadedAt}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>
    </article>
  );
}
