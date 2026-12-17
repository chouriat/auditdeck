import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { AssetsWorkspacePanel } from '../src/components/audits/workspace/AssetsWorkspacePanel';
import { RiskRegisterWorkspacePanel } from '../src/components/audits/workspace/RiskRegisterWorkspacePanel';

describe('Task 5.10 — Assets & Risk Register workspace panels (FR-100)', () => {
  it('renders Auditee asset inventory with CIA ratings and edit controls when permitted', () => {
    const html = renderToStaticMarkup(
      <AssetsWorkspacePanel
        auditeeId="auditee-1"
        auditeeName="Acme Cloud"
        assets={[
          {
            id: 'asset-1',
            orgId: 'org-1',
            auditeeId: 'auditee-1',
            name: 'Customer Billing Database',
            type: 'Database',
            owner: 'Platform Team',
            confidentiality: 5,
            integrity: 5,
            availability: 4,
          },
        ]}
        canManageAssets={true}
        onAssetsChange={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );

    expect(html).toContain('Asset register — Acme Cloud (1)');
    expect(html).toContain('Customer Billing Database');
    expect(html).toContain('Platform Team');
    expect(html).toContain('data-testid="asset-form"');
  });

  it('renders inherent and residual 5x5 matrices, above-appetite warning badge, and Create actions from mitigations CTA', () => {
    const html = renderToStaticMarkup(
      <RiskRegisterWorkspacePanel
        auditId="audit-1"
        auditStatus="IN_PROGRESS"
        riskAppetite={9}
        assets={[
          {
            id: 'asset-1',
            orgId: 'org-1',
            auditeeId: 'auditee-1',
            name: 'Customer Billing Database',
            type: 'Database',
            owner: 'Platform Team',
            confidentiality: 5,
            integrity: 5,
            availability: 4,
          },
        ]}
        findings={[]}
        risks={[
          {
            id: 'risk-1',
            orgId: 'org-1',
            auditId: 'audit-1',
            code: 'R-001',
            title: 'Admin console lacks phishing-resistant MFA',
            assetIds: ['asset-1'],
            assets: [
              {
                id: 'asset-1',
                name: 'Customer Billing Database',
                type: 'Database',
                owner: 'Platform Team',
                confidentiality: 5,
                integrity: 5,
                availability: 4,
              },
            ],
            threat: 'Credential stuffing',
            vulnerability: 'SMS OTP permitted',
            existingControls: 'VPN access required',
            inherentLikelihood: 5,
            inherentImpact: 5,
            inherentScore: 25,
            inherentLevel: 'CRITICAL',
            residualLikelihood: 4,
            residualImpact: 4,
            residualScore: 16,
            residualLevel: 'HIGH',
            aboveAppetite: true,
            treatment: 'MITIGATE',
            treatmentDetails: 'Roll out WebAuthn keys',
            ownerName: 'IAM Team',
            dueDate: '2027-02-15T00:00:00.000Z',
            acceptedById: null,
            acceptedBy: null,
            acceptedByRole: null,
            acceptedByExternal: null,
            acceptedAt: null,
            status: 'OPEN',
            findingIds: [],
            findings: [],
          },
        ]}
        canManageRisks={true}
        canAcceptRisks={true}
        canManageActions={true}
        onRisksChange={() => undefined}
        onActionsReplaced={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );

    expect(html).toContain('Inherent Risk Matrix (5×5)');
    expect(html).toContain('Residual Risk Matrix (5×5)');
    expect(html).toContain('data-testid="risk-above-appetite-badge-R-001"');
    expect(html).toContain('Create actions from mitigations (1)');
    expect(html).toContain('R-001');
    expect(html).toContain('Customer Billing Database');
  });
});
