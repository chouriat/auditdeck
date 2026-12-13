import Link from 'next/link';
import { notFound } from 'next/navigation';

import { buildChecklistSections } from '@auditdeck/core';

import {
  TARGET_TYPE_ICONS,
  TARGET_TYPE_LABELS,
} from '../../../components/targets/TargetFormFields';
import {
  AUDIT_OBJECTIVE_LABELS,
  AUDIT_PARTY_LABELS,
  SEVERITY_BADGE_META,
} from '../../../components/templates/template-labels';
import { WorkspaceHeader } from '../../../components/workspace/WorkspaceHeader';
import { env } from '../../../env';
import { getAuditDetailOrNullForOrg, listAuditItemsForOrg } from '../../../server/services/audits';
import { requirePageSession } from '../../../server/session';

export interface AuditDetailPageProps {
  readonly params: Promise<{ readonly id: string }>;
}

export default async function AuditDetailPage({ params }: AuditDetailPageProps) {
  const actor = await requirePageSession();
  const { id } = await params;

  const detail = await getAuditDetailOrNullForOrg({
    orgId: actor.organization.id,
    auditId: id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  });

  if (!detail) {
    notFound();
  }

  const { items } = await listAuditItemsForOrg({
    orgId: actor.organization.id,
    auditId: detail.audit.id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  });

  const sections = buildChecklistSections(
    detail.audit.templates.map((tpl) => tpl.content),
    items,
  );

  return (
    <div className="min-h-screen bg-slate-50">
      <WorkspaceHeader
        appName={env.APP_NAME}
        organizationName={actor.organization.name}
        userName={actor.user.name}
        userEmail={actor.user.email}
        role={actor.membership.role}
        mfaEnabled={actor.user.mfaEnabled}
        activeNav="audits"
      />

      <main className="mx-auto max-w-5xl space-y-6 px-6 py-10">
        <div>
          <Link
            href="/"
            className="inline-flex items-center gap-1 text-sm font-medium text-slate-700 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            <span aria-hidden="true">←</span>
            <span>Back to dashboard</span>
          </Link>
        </div>

        <section
          aria-label="Audit header"
          data-testid="audit-detail-header"
          className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
                  {detail.audit.title}
                </h1>
                <span
                  data-testid="audit-status-badge"
                  className="rounded-full border border-slate-300 bg-slate-100 px-3 py-0.5 text-xs font-semibold text-slate-800"
                >
                  {detail.audit.status}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-0.5 text-xs font-medium text-slate-800">
                  {AUDIT_PARTY_LABELS[detail.audit.party]}
                </span>
                {detail.audit.objectives.map((obj, idx) => (
                  <span
                    key={obj}
                    className="rounded-md border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-xs font-medium text-indigo-950"
                  >
                    {idx === 0 ? '★ ' : ''}
                    {AUDIT_OBJECTIVE_LABELS[obj]}
                  </span>
                ))}
              </div>

              <p className="text-sm text-slate-600">
                Auditee: <strong className="text-slate-900">{detail.audit.auditee.name}</strong> ·
                Lead: <strong className="text-slate-900">{detail.audit.lead.name}</strong> ·{' '}
                <span data-testid="audit-item-count">{items.length} checklist items</span>
              </p>

              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                {detail.audit.targets.map((target) => (
                  <span
                    key={target.id}
                    className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs text-slate-800"
                  >
                    <span aria-hidden="true">{TARGET_TYPE_ICONS[target.type]}</span>
                    <span>
                      {target.name} ({TARGET_TYPE_LABELS[target.type]} · {target.environment})
                    </span>
                  </span>
                ))}
                {detail.audit.frameworks.map((fw) => (
                  <code
                    key={fw.id}
                    className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-xs text-emerald-950"
                  >
                    {fw.key}
                  </code>
                ))}
              </div>
            </div>

            {!detail.audit.authorization ? (
              <div
                data-testid="missing-authorization-banner"
                className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2 text-xs text-amber-950"
              >
                <span aria-hidden="true">⚠ </span>
                Authorization pending — required before moving past DRAFT or publishing.
              </div>
            ) : null}
          </div>
        </section>

        <section
          aria-label="Generated audit checklist"
          data-testid="audit-checklist-sections"
          className="space-y-5"
        >
          {sections.templates.map((tplSection) => (
            <div
              key={tplSection.templateKey}
              className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
            >
              <div className="flex items-center justify-between border-b border-slate-200 pb-3">
                <h2 className="text-base font-semibold text-slate-900">
                  {tplSection.templateName}{' '}
                  <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-700">
                    {tplSection.templateKey} v{tplSection.version}
                  </code>
                </h2>
              </div>

              {tplSection.areas.map((area) => (
                <div
                  key={area.areaKey}
                  className="rounded-lg border border-slate-200 bg-slate-50 p-4"
                >
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-900">
                      Area {area.number} ({area.areaKey}): {area.title}
                    </h3>
                    <span className="text-xs font-medium text-slate-600">
                      {area.hasApplicableItems
                        ? `${area.items.length} items`
                        : area.emptyStateLabel}
                    </span>
                  </div>

                  {area.hasApplicableItems ? (
                    <ul className="mt-2.5 divide-y divide-slate-200">
                      {area.items.map((item) => {
                        const sevMeta = SEVERITY_BADGE_META[item.guidance.defaultSeverity];
                        return (
                          <li
                            key={item.id}
                            className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs"
                          >
                            <div className="flex items-center gap-2">
                              <code className="rounded bg-white px-1.5 py-0.5 font-mono font-semibold text-slate-900">
                                {item.itemKey}
                              </code>
                              <span className="text-slate-900">{item.title}</span>
                            </div>
                            <span
                              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-medium ${sevMeta.className}`}
                            >
                              <span aria-hidden="true">{sevMeta.icon}</span>
                              <span>{sevMeta.label}</span>
                            </span>
                          </li>
                        );
                      })}
                    </ul>
                  ) : null}
                </div>
              ))}
            </div>
          ))}
        </section>
      </main>
    </div>
  );
}
