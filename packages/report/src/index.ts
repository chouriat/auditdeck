export type ReportFormat = 'markdown' | 'html' | 'pdf';

export { escapeHtml, toHtml, type ToHtmlOptions } from './html.js';
export {
  toRulesOfEngagementHtml,
  type RulesOfEngagementHtmlContact,
  type RulesOfEngagementHtmlDocument,
  type RulesOfEngagementHtmlTarget,
} from './roe-html.js';
export {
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
  TEST_APPROACH_LABELS,
  TRIGGER_LABELS,
} from './labels.js';
export { toMarkdown } from './markdown.js';
