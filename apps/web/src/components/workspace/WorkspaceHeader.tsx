import Link from 'next/link';

import { can, type Role } from '@auditdeck/core';

import { SignOutButton } from '../auth/SignOutButton';

export interface WorkspaceHeaderProps {
  readonly appName: string;
  readonly organizationName: string;
  readonly userName: string;
  readonly userEmail: string;
  readonly role: Role;
  readonly mfaEnabled: boolean;
  readonly activeNav:
    | 'dashboard'
    | 'portal'
    | 'new-audit'
    | 'audits'
    | 'auditees'
    | 'templates'
    | 'organization-settings';
}

export function WorkspaceHeader({
  appName,
  organizationName,
  userName,
  userEmail,
  role,
  mfaEnabled,
  activeNav,
}: WorkspaceHeaderProps) {
  const canCreateAudit = can(role, 'audit.create');
  const canViewAuditees = can(role, 'auditee.view');
  const canViewTemplates = can(role, 'template.view');
  const canViewOrgSettings = can(role, 'org.settings.view');

  return (
    <header className="border-b border-slate-200 bg-white">
      <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-4 px-6 py-4">
        <div className="flex flex-wrap items-center gap-6">
          <div>
            <Link
              href="/"
              className="text-lg font-semibold tracking-tight text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {appName}
            </Link>
            <p className="text-xs text-slate-600">
              <span className="font-medium text-slate-800">{organizationName}</span> · {userName} (
              {userEmail})
            </p>
          </div>

          <nav aria-label="Workspace navigation" className="flex items-center gap-2">
            <Link
              href="/"
              aria-current={
                activeNav === 'dashboard' ||
                ((role === 'VIEWER' || role === 'AUDITEE_RESPONDER') && activeNav === 'portal')
                  ? 'page'
                  : undefined
              }
              className={`rounded-lg px-3 py-1.5 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                activeNav === 'dashboard' ||
                ((role === 'VIEWER' || role === 'AUDITEE_RESPONDER') && activeNav === 'portal')
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              {role === 'VIEWER'
                ? 'Client portal'
                : role === 'AUDITEE_RESPONDER'
                  ? 'Responder portal'
                  : 'Dashboard'}
            </Link>
            {canCreateAudit ? (
              <Link
                href="/audits/new"
                aria-current={activeNav === 'new-audit' ? 'page' : undefined}
                className={`rounded-lg px-3 py-1.5 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeNav === 'new-audit'
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                New audit
              </Link>
            ) : null}
            {canViewAuditees ? (
              <Link
                href="/auditees"
                aria-current={activeNav === 'auditees' ? 'page' : undefined}
                className={`rounded-lg px-3 py-1.5 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeNav === 'auditees'
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                Auditees &amp; targets
              </Link>
            ) : null}
            {canViewTemplates ? (
              <Link
                href="/templates"
                aria-current={activeNav === 'templates' ? 'page' : undefined}
                className={`rounded-lg px-3 py-1.5 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeNav === 'templates'
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                Templates
              </Link>
            ) : null}
            {canViewOrgSettings ? (
              <Link
                href="/settings/organization"
                aria-current={activeNav === 'organization-settings' ? 'page' : undefined}
                className={`rounded-lg px-3 py-1.5 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeNav === 'organization-settings'
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                Organization settings
              </Link>
            ) : null}
          </nav>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-slate-100 px-3 py-1 text-xs font-medium text-slate-800">
            <span aria-hidden="true">◆</span>
            <span>Role: {role}</span>
          </span>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
              mfaEnabled
                ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                : 'border-slate-300 bg-slate-50 text-slate-700'
            }`}
          >
            <span aria-hidden="true">{mfaEnabled ? '✓' : '○'}</span>
            <span>{mfaEnabled ? 'MFA enabled' : 'MFA optional'}</span>
          </span>

          <Link
            href="/mfa/setup"
            className="text-xs font-medium text-slate-700 underline underline-offset-2 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            MFA &amp; recovery
          </Link>

          <SignOutButton variant="subtle" />
        </div>
      </div>
    </header>
  );
}
