import Link from 'next/link';

import { can, type Role } from '@auditdeck/core';

import { SignOutButton } from '../auth/SignOutButton';
import { BrandMark } from '../brand/BrandMark';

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

  const portalActive =
    activeNav === 'dashboard' ||
    ((role === 'VIEWER' || role === 'AUDITEE_RESPONDER') && activeNav === 'portal');

  const items: { href: string; label: string; active: boolean; show: boolean }[] = [
    {
      href: '/',
      label:
        role === 'VIEWER'
          ? 'Client portal'
          : role === 'AUDITEE_RESPONDER'
            ? 'Responder portal'
            : 'Dashboard',
      active: portalActive,
      show: true,
    },
    {
      href: '/audits/new',
      label: 'New audit',
      active: activeNav === 'new-audit',
      show: canCreateAudit,
    },
    {
      href: '/auditees',
      label: 'Auditees & targets',
      active: activeNav === 'auditees',
      show: canViewAuditees,
    },
    {
      href: '/templates',
      label: 'Templates',
      active: activeNav === 'templates',
      show: canViewTemplates,
    },
    {
      href: '/settings/organization',
      label: 'Organization settings',
      active: activeNav === 'organization-settings',
      show: canViewOrgSettings,
    },
  ];

  const initials =
    userName
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((part) => part[0]?.toUpperCase() ?? '')
      .join('') || '?';

  return (
    <header className="bg-ink text-white">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-x-6 gap-y-3 px-4 pt-4 sm:px-6 lg:px-8">
        <Link
          href="/"
          className="inline-flex items-center gap-2.5 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-highlight"
        >
          <BrandMark className="h-8 w-8" />
          <span className="font-display text-xl font-bold text-white">{appName}</span>
        </Link>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-full bg-white/10 px-2.5 py-1 font-medium text-slate-100">
            <span aria-hidden="true" className="text-highlight">
              ◆
            </span>
            <span>Role: {role}</span>
          </span>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 font-medium ${
              mfaEnabled ? 'bg-emerald-400/15 text-emerald-200' : 'bg-white/10 text-slate-300'
            }`}
          >
            <span aria-hidden="true">{mfaEnabled ? '✓' : '○'}</span>
            <span>{mfaEnabled ? 'MFA enabled' : 'MFA optional'}</span>
          </span>
          <Link
            href="/mfa/setup"
            className="rounded px-1.5 py-1 font-medium text-slate-300 underline decoration-white/30 underline-offset-4 hover:text-white hover:decoration-highlight focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-highlight"
          >
            MFA &amp; recovery
          </Link>
          <span className="ml-1 hidden h-6 w-px bg-white/15 sm:block" aria-hidden="true" />
          <span className="flex items-center gap-2 pl-1">
            <span
              aria-hidden="true"
              className="inline-flex h-8 w-8 items-center justify-center rounded-full bg-slate-700 font-display text-sm font-bold text-white ring-2 ring-white/10"
            >
              {initials}
            </span>
            <span className="hidden leading-tight md:block">
              <span className="block text-sm font-medium text-white">{userName}</span>
              <span className="block text-slate-400">
                {organizationName} · {userEmail}
              </span>
            </span>
          </span>
          <SignOutButton variant="inverse" />
        </div>
      </div>

      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <nav
          aria-label="Workspace navigation"
          className="-mx-1 mt-3 flex items-end gap-1 overflow-x-auto"
        >
          {items
            .filter((item) => item.show)
            .map((item) => (
              <Link
                key={item.href}
                href={item.href}
                aria-current={item.active ? 'page' : undefined}
                className={`relative shrink-0 rounded-t-lg px-3.5 pt-2 pb-3 text-sm font-medium whitespace-nowrap focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-highlight ${
                  item.active
                    ? 'bg-paper text-slate-900'
                    : 'text-slate-300 hover:bg-white/5 hover:text-white'
                }`}
              >
                {item.active ? (
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-3.5 top-0 h-[3px] rounded-b bg-highlight"
                  />
                ) : null}
                {item.label}
              </Link>
            ))}
        </nav>
      </div>
    </header>
  );
}
