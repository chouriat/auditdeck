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

const ROLE_LABELS: Readonly<Record<Role, string>> = Object.freeze({
  OWNER: 'Owner',
  LEAD_AUDITOR: 'Lead auditor',
  AUDITOR: 'Auditor',
  VIEWER: 'Client viewer',
  AUDITEE_RESPONDER: 'Auditee responder',
});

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

  const items: {
    href: string;
    label: string;
    accessibleName?: string;
    active: boolean;
    show: boolean;
  }[] = [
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
      label: 'Settings',
      accessibleName: 'Organization settings',
      active: activeNav === 'organization-settings',
      show: canViewOrgSettings,
    },
  ];

  const focusRing =
    'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand-soft';

  return (
    <header className="bg-ink text-white">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-8 px-4 sm:px-6 lg:px-8">
        <Link href="/" className={`inline-flex h-16 items-center gap-2.5 rounded-md ${focusRing}`}>
          <BrandMark tone="onDark" className="h-8 w-8" />
          <span className="font-display text-xl font-bold tracking-tight text-white">
            {appName}
          </span>
        </Link>

        <nav
          aria-label="Workspace navigation"
          className="order-last -mx-3 flex w-full items-stretch gap-0.5 overflow-x-auto border-t border-ink-line lg:order-none lg:mx-0 lg:w-auto lg:flex-1 lg:border-t-0"
        >
          {items
            .filter((item) => item.show)
            .map((item) => (
              <Link
                key={item.href}
                href={item.href}
                aria-current={item.active ? 'page' : undefined}
                aria-label={item.accessibleName}
                className={`relative flex shrink-0 items-center px-3 py-4 text-[15px] whitespace-nowrap focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-brand-soft lg:h-16 lg:py-0 ${
                  item.active
                    ? 'font-semibold text-white shadow-[inset_0_-3px_0_var(--color-highlight)]'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                {item.label}
              </Link>
            ))}
        </nav>

        <div className="ml-auto flex items-center gap-4 py-3 lg:ml-0">
          <div className="hidden text-right leading-tight sm:block lg:hidden xl:block">
            <p className="max-w-48 truncate text-sm font-semibold text-white">{userName}</p>
            <p className="mt-0.5 max-w-48 truncate text-[13px] text-slate-300">
              {organizationName}, {ROLE_LABELS[role]}
            </p>
            <p className="sr-only">{userEmail}</p>
          </div>
          <Link
            href="/mfa/setup"
            className={`inline-flex items-center gap-1.5 rounded-md px-1 py-1 text-[13px] whitespace-nowrap ${focusRing} ${
              mfaEnabled ? 'text-emerald-200 hover:text-white' : 'text-slate-300 hover:text-white'
            }`}
          >
            <svg viewBox="0 0 16 16" aria-hidden="true" className="h-3.5 w-3.5">
              {mfaEnabled ? (
                <path
                  d="M3.5 8.5l3 3 6-7"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              ) : (
                <circle cx="8" cy="8" r="5" fill="none" stroke="currentColor" strokeWidth="1.6" />
              )}
            </svg>
            <span>{mfaEnabled ? 'MFA enabled' : 'MFA optional'}</span>
            <span className="sr-only">: MFA &amp; recovery settings</span>
          </Link>
          <SignOutButton variant="inverse" />
        </div>
      </div>
    </header>
  );
}
