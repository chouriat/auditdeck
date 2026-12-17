import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  AuditProfilesConfigSchema,
  computeSeCampaignRatesOrNull,
  CreateSeCampaignInputSchema,
  describeAuditActivityEntry,
  doesProfileIncludeSeCampaigns,
  isSeCampaignApproved,
  parseStoredSeCampaignApproval,
  parseStoredSeCampaignMetrics,
  resolveProfile,
  SeCampaignType,
  summarizeSeCampaigns,
  UpdateSeCampaignInputSchema,
} from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const profilesConfig = AuditProfilesConfigSchema.parse(
  parse(readFileSync(path.join(repoRoot, 'content', 'audit-profiles.yaml'), 'utf8')),
);

describe('Task 5.9: Social engineering campaigns, approval gate & aggregate rates (FR-99)', () => {
  it('detects social_engineering_campaigns profile module strictly from ResolvedProfile.modules', () => {
    const pentestProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.PENETRATION_SOCIAL_ENGINEERING,
    ]);
    const vulnProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);

    expect(doesProfileIncludeSeCampaigns(pentestProfile)).toBe(true);
    expect(doesProfileIncludeSeCampaigns(vulnProfile)).toBe(false);
  });

  it('blocks metrics without approval, rejects clicked > delivered and recipient names, and computes rates', () => {
    // Unapproved campaign without metrics succeeds
    const unapprovedDraft = CreateSeCampaignInputSchema.safeParse({
      type: SeCampaignType.PHISHING,
      populationSize: 200,
      startAt: '2026-12-10',
      endAt: '2026-12-15',
    });
    expect(unapprovedDraft.success).toBe(true);

    // Metrics without approval -> blocked
    const metricsWithoutApproval = CreateSeCampaignInputSchema.safeParse({
      type: SeCampaignType.PHISHING,
      populationSize: 200,
      metrics: {
        sent: 200,
        delivered: 190,
        opened: 80,
        clicked: 20,
        submitted: 5,
        reported: 60,
      },
    });
    expect(metricsWithoutApproval.success).toBe(false);

    // Invalid funnel metrics (clicked > delivered) -> rejected
    const invalidFunnel = CreateSeCampaignInputSchema.safeParse({
      type: SeCampaignType.PHISHING,
      populationSize: 200,
      approval: {
        name: 'Dana Director',
        role: 'VP Security',
        date: '2026-12-09',
        evidenceId: 'ev_se_approval_1',
      },
      metrics: {
        sent: 200,
        delivered: 100,
        opened: 50,
        clicked: 120,
        submitted: 5,
        reported: 20,
      },
    });
    expect(invalidFunnel.success).toBe(false);

    // Individual recipient names/emails -> rejected by z.strictObject
    const withIndividualNames = CreateSeCampaignInputSchema.safeParse({
      type: SeCampaignType.PHISHING,
      populationSize: 200,
      recipients: ['alice@example.com'],
    });
    expect(withIndividualNames.success).toBe(false);

    // Approved campaign with valid aggregate metrics -> succeeds & computes rates
    const validApproved = CreateSeCampaignInputSchema.safeParse({
      type: SeCampaignType.PHISHING,
      populationSize: 200,
      approval: {
        name: 'Dana Director',
        role: 'VP Security',
        date: '2026-12-09',
        documentEvidenceId: 'ev_se_approval_1',
      },
      metrics: {
        sent: 200,
        delivered: 160,
        opened: 80,
        clicked: 40,
        submitted: 8,
        reported: 64,
        minutesToFirstReport: 4,
      },
    });
    expect(validApproved.success).toBe(true);
    if (validApproved.success) {
      expect(isSeCampaignApproved(validApproved.data.approval)).toBe(true);
      expect(parseStoredSeCampaignApproval(validApproved.data.approval)?.evidenceId).toBe(
        'ev_se_approval_1',
      );
      const parsedMetrics = parseStoredSeCampaignMetrics(validApproved.data.metrics);
      const rates = computeSeCampaignRatesOrNull(parsedMetrics);
      expect(rates).toEqual({
        deliveryRate: 80,
        openRate: 50,
        clickRate: 25,
        submitRate: 5,
        reportRate: 40,
      });

      const summary = summarizeSeCampaigns([
        {
          type: SeCampaignType.PHISHING,
          isApproved: true,
          metrics: parsedMetrics,
        },
        {
          type: SeCampaignType.VISHING,
          isApproved: false,
          metrics: null,
        },
      ]);
      expect(summary.total).toBe(2);
      expect(summary.approved).toBe(1);
      expect(summary.unapproved).toBe(1);
      expect(summary.measured).toBe(1);
    }

    expect(UpdateSeCampaignInputSchema.safeParse({}).success).toBe(false);
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.SE_CAMPAIGN_UPDATED,
        entityType: 'SocialEngineeringCampaign',
        actorName: 'Alex Lead',
        meta: { type: 'PHISHING', recordedMetrics: true },
      }),
    ).toBe('Alex Lead recorded aggregate metrics for PHISHING campaign');
  });
});
