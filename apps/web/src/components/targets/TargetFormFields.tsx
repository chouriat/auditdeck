'use client';

import { type TargetResponse } from '@auditdeck/api-client';
import {
  getIdentifierFieldsForTargetType,
  normalizeTargetIdentifiersForType,
  TargetTypeValues,
  type ContactPerson,
  type TargetIdentifierField,
  type TargetIdentifiers,
  type TargetTechStack,
  type TargetType,
} from '@auditdeck/core';

export const TARGET_TYPE_LABELS: Readonly<Record<TargetType, string>> = Object.freeze({
  WEBSITE: 'Website',
  WEB_API: 'Web API',
  MOBILE_IOS: 'Mobile app (iOS)',
  MOBILE_ANDROID: 'Mobile app (Android)',
  INFRASTRUCTURE: 'Infrastructure',
  ORGANIZATION: 'Organization (whole-org)',
  OTHER: 'Other',
});

export const TARGET_TYPE_ICONS: Readonly<Record<TargetType, string>> = Object.freeze({
  WEBSITE: '◈',
  WEB_API: '⇄',
  MOBILE_IOS: '▣',
  MOBILE_ANDROID: '▤',
  INFRASTRUCTURE: '⬡',
  ORGANIZATION: '◎',
  OTHER: '◇',
});

export interface IdentifierFieldMeta {
  readonly label: string;
  readonly placeholder: string;
  readonly helperText: string;
}

export function getTargetIdentifierFieldMeta(
  type: TargetType,
  field: TargetIdentifierField,
): IdentifierFieldMeta {
  switch (field) {
    case 'urls': {
      if (type === 'MOBILE_IOS') {
        return {
          label: 'App Store links',
          placeholder: 'https://apps.apple.com/app/example/id123456789',
          helperText: 'One HTTP/HTTPS store or TestFlight URL per line.',
        };
      }
      if (type === 'MOBILE_ANDROID') {
        return {
          label: 'Play Store links',
          placeholder: 'https://play.google.com/store/apps/details?id=com.example.app',
          helperText: 'One HTTP/HTTPS Play Store or distribution URL per line.',
        };
      }
      if (type === 'WEBSITE') {
        return {
          label: 'Website URLs',
          placeholder: 'https://app.example.com',
          helperText: 'One HTTP/HTTPS origin or entry URL per line.',
        };
      }
      return {
        label: 'URLs',
        placeholder: 'https://portal.example.com',
        helperText: 'One HTTP/HTTPS URL per line.',
      };
    }
    case 'apiBaseUrls':
      return {
        label: 'API base URLs',
        placeholder: 'https://api.example.com/v1',
        helperText: 'One HTTP/HTTPS API base URL per line.',
      };
    case 'domains':
      return {
        label: 'Domains',
        placeholder: 'app.example.com',
        helperText: 'One hostname or apex domain per line.',
      };
    case 'bundleIds':
      if (type === 'MOBILE_ANDROID') {
        return {
          label: 'Application / package IDs',
          placeholder: 'com.example.android',
          helperText: 'One Android applicationId / package name per line.',
        };
      }
      return {
        label: 'Bundle IDs',
        placeholder: 'com.example.ios',
        helperText: 'One Apple CFBundleIdentifier per line.',
      };
    case 'ipRanges':
      return {
        label: 'IP ranges / CIDRs',
        placeholder: '203.0.113.0/24',
        helperText: 'One IPv4/IPv6 address or CIDR block per line.',
      };
    case 'cloudAccounts':
      return {
        label: 'Cloud accounts',
        placeholder: 'aws:123456789012',
        helperText: 'One cloud account, subscription, or project identifier per line.',
      };
  }
}

export interface TargetIdentifierDisplayGroup {
  readonly field: TargetIdentifierField;
  readonly label: string;
  readonly values: readonly string[];
}

export function getTargetIdentifierDisplayGroups(
  type: TargetType,
  identifiers: TargetIdentifiers,
): readonly TargetIdentifierDisplayGroup[] {
  const fields = getIdentifierFieldsForTargetType(type);
  const groups: TargetIdentifierDisplayGroup[] = [];

  for (const field of fields) {
    const values = identifiers[field];
    if (values.length > 0) {
      groups.push({
        field,
        label: getTargetIdentifierFieldMeta(type, field).label,
        values,
      });
    }
  }

  return groups;
}

export interface TargetFormDraft {
  readonly name: string;
  readonly type: TargetType;
  readonly environment: string;
  readonly identifierText: Readonly<Record<TargetIdentifierField, string>>;
  readonly technologiesText: string;
  readonly techNotes: string;
  readonly ownerName: string;
  readonly ownerEmail: string;
  readonly ownerRole: string;
}

export function createTargetFormDraft(initial?: TargetResponse | null): TargetFormDraft {
  if (!initial) {
    return {
      name: '',
      type: 'WEBSITE',
      environment: 'production',
      identifierText: {
        urls: '',
        domains: '',
        bundleIds: '',
        apiBaseUrls: '',
        ipRanges: '',
        cloudAccounts: '',
      },
      technologiesText: '',
      techNotes: '',
      ownerName: '',
      ownerEmail: '',
      ownerRole: '',
    };
  }

  return {
    name: initial.name,
    type: initial.type,
    environment: initial.environment,
    identifierText: {
      urls: initial.identifiers.urls.join('\n'),
      domains: initial.identifiers.domains.join('\n'),
      bundleIds: initial.identifiers.bundleIds.join('\n'),
      apiBaseUrls: initial.identifiers.apiBaseUrls.join('\n'),
      ipRanges: initial.identifiers.ipRanges.join('\n'),
      cloudAccounts: initial.identifiers.cloudAccounts.join('\n'),
    },
    technologiesText: initial.techStack?.technologies.join(', ') ?? '',
    techNotes: initial.techStack?.notes ?? '',
    ownerName: initial.ownerContact?.name ?? '',
    ownerEmail: initial.ownerContact?.email ?? '',
    ownerRole: initial.ownerContact?.role ?? '',
  };
}

function splitLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function splitCommaOrLines(text: string): string[] {
  return text
    .split(/[\r\n,]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

export interface ParsedTargetFormPayload {
  readonly name: string;
  readonly type: TargetType;
  readonly environment: string;
  readonly identifiers: TargetIdentifiers;
  readonly techStack: TargetTechStack | null;
  readonly ownerContact: ContactPerson | null;
}

export function parseTargetFormDraft(draft: TargetFormDraft): ParsedTargetFormPayload {
  const name = draft.name.trim();
  const environment = draft.environment.trim();

  if (name.length === 0) {
    throw new Error('Enter a target name.');
  }
  if (environment.length === 0) {
    throw new Error('Enter an environment (for example, production or staging).');
  }

  const applicableFields = new Set<TargetIdentifierField>(
    getIdentifierFieldsForTargetType(draft.type),
  );

  const rawIdentifiers: TargetIdentifiers = {
    urls: applicableFields.has('urls') ? splitLines(draft.identifierText.urls) : [],
    domains: applicableFields.has('domains') ? splitLines(draft.identifierText.domains) : [],
    bundleIds: applicableFields.has('bundleIds') ? splitLines(draft.identifierText.bundleIds) : [],
    apiBaseUrls: applicableFields.has('apiBaseUrls')
      ? splitLines(draft.identifierText.apiBaseUrls)
      : [],
    ipRanges: applicableFields.has('ipRanges') ? splitLines(draft.identifierText.ipRanges) : [],
    cloudAccounts: applicableFields.has('cloudAccounts')
      ? splitLines(draft.identifierText.cloudAccounts)
      : [],
  };

  let identifiers: TargetIdentifiers;
  try {
    identifiers = normalizeTargetIdentifiersForType(draft.type, rawIdentifiers);
  } catch {
    throw new Error(
      'Check target URLs and identifiers. URLs must be valid http:// or https:// addresses.',
    );
  }

  const technologies = splitCommaOrLines(draft.technologiesText);
  const techNotes = draft.techNotes.trim();
  const techStack: TargetTechStack | null =
    technologies.length > 0 || techNotes.length > 0
      ? {
          technologies,
          ...(techNotes.length > 0 ? { notes: techNotes } : {}),
        }
      : null;

  const ownerName = draft.ownerName.trim();
  const ownerEmail = draft.ownerEmail.trim();
  const ownerRole = draft.ownerRole.trim();

  if (ownerName.length === 0 && (ownerEmail.length > 0 || ownerRole.length > 0)) {
    throw new Error('Enter an owner contact name when providing an owner email or role.');
  }

  const ownerContact: ContactPerson | null =
    ownerName.length > 0
      ? {
          name: ownerName,
          ...(ownerEmail.length > 0 ? { email: ownerEmail } : {}),
          ...(ownerRole.length > 0 ? { role: ownerRole } : {}),
        }
      : null;

  return {
    name,
    type: draft.type,
    environment,
    identifiers,
    techStack,
    ownerContact,
  };
}

export interface TargetFormFieldsProps {
  readonly idPrefix: string;
  readonly draft: TargetFormDraft;
  readonly onChange: (next: TargetFormDraft) => void;
  readonly disabled?: boolean;
}

export function TargetFormFields({
  idPrefix,
  draft,
  onChange,
  disabled = false,
}: TargetFormFieldsProps) {
  const applicableIdentifierFields = getIdentifierFieldsForTargetType(draft.type);

  function updateIdentifierField(field: TargetIdentifierField, value: string) {
    onChange({
      ...draft,
      identifierText: {
        ...draft.identifierText,
        [field]: value,
      },
    });
  }

  return (
    <div className="space-y-5">
      <div className="grid gap-4 sm:grid-cols-3">
        <div>
          <label
            htmlFor={`${idPrefix}-target-name`}
            className="block text-sm font-medium text-slate-800"
          >
            Target name
          </label>
          <input
            id={`${idPrefix}-target-name`}
            type="text"
            required
            disabled={disabled}
            value={draft.name}
            onChange={(event) => onChange({ ...draft, name: event.target.value })}
            placeholder="Customer portal"
            className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
          />
        </div>

        <div>
          <label
            htmlFor={`${idPrefix}-target-type`}
            className="block text-sm font-medium text-slate-800"
          >
            Target type
          </label>
          <select
            id={`${idPrefix}-target-type`}
            disabled={disabled}
            value={draft.type}
            onChange={(event) =>
              onChange({
                ...draft,
                type: event.target.value as TargetType,
              })
            }
            className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
          >
            {TargetTypeValues.map((typeValue) => (
              <option key={typeValue} value={typeValue}>
                {TARGET_TYPE_LABELS[typeValue]}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor={`${idPrefix}-target-environment`}
            className="block text-sm font-medium text-slate-800"
          >
            Environment
          </label>
          <input
            id={`${idPrefix}-target-environment`}
            type="text"
            required
            disabled={disabled}
            value={draft.environment}
            onChange={(event) => onChange({ ...draft, environment: event.target.value })}
            placeholder="production"
            className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
          />
        </div>
      </div>

      <fieldset className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
        <legend className="px-1.5 text-xs font-semibold tracking-wide text-slate-700 uppercase">
          Target identifiers ({TARGET_TYPE_LABELS[draft.type]})
        </legend>

        {applicableIdentifierFields.length === 0 ? (
          <p
            data-testid="organization-target-identifiers-notice"
            className="text-sm text-slate-700"
          >
            <span aria-hidden="true" className="mr-1.5">
              ℹ
            </span>
            Organization-wide targets cover policies, people, and processes and do not take network,
            URL, or app bundle identifiers.
          </p>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            {applicableIdentifierFields.map((field) => {
              const meta = getTargetIdentifierFieldMeta(draft.type, field);
              const inputId = `${idPrefix}-identifier-${field}`;
              return (
                <div key={field}>
                  <label htmlFor={inputId} className="block text-sm font-medium text-slate-800">
                    {meta.label}
                  </label>
                  <textarea
                    id={inputId}
                    rows={3}
                    disabled={disabled}
                    value={draft.identifierText[field]}
                    onChange={(event) => updateIdentifierField(field, event.target.value)}
                    placeholder={meta.placeholder}
                    className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
                  />
                  <p className="mt-1 text-xs text-slate-600">{meta.helperText}</p>
                </div>
              );
            })}
          </div>
        )}
      </fieldset>

      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label
            htmlFor={`${idPrefix}-technologies`}
            className="block text-sm font-medium text-slate-800"
          >
            Technologies (optional)
          </label>
          <input
            id={`${idPrefix}-technologies`}
            type="text"
            disabled={disabled}
            value={draft.technologiesText}
            onChange={(event) => onChange({ ...draft, technologiesText: event.target.value })}
            placeholder="Next.js, PostgreSQL, Cloudflare"
            className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
          />
        </div>

        <div>
          <label
            htmlFor={`${idPrefix}-tech-notes`}
            className="block text-sm font-medium text-slate-800"
          >
            Tech stack notes (optional)
          </label>
          <input
            id={`${idPrefix}-tech-notes`}
            type="text"
            disabled={disabled}
            value={draft.techNotes}
            onChange={(event) => onChange({ ...draft, techNotes: event.target.value })}
            placeholder="WAF enabled, OIDC SSO"
            className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
          />
        </div>
      </div>

      <fieldset className="rounded-lg border border-slate-200 bg-white p-4">
        <legend className="px-1.5 text-xs font-semibold tracking-wide text-slate-700 uppercase">
          Target owner contact (optional)
        </legend>

        <div className="grid gap-4 sm:grid-cols-3">
          <div>
            <label
              htmlFor={`${idPrefix}-owner-name`}
              className="block text-sm font-medium text-slate-800"
            >
              Owner name
            </label>
            <input
              id={`${idPrefix}-owner-name`}
              type="text"
              disabled={disabled}
              value={draft.ownerName}
              onChange={(event) => onChange({ ...draft, ownerName: event.target.value })}
              placeholder="Alex Martin"
              className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
            />
          </div>

          <div>
            <label
              htmlFor={`${idPrefix}-owner-email`}
              className="block text-sm font-medium text-slate-800"
            >
              Owner email
            </label>
            <input
              id={`${idPrefix}-owner-email`}
              type="email"
              disabled={disabled}
              value={draft.ownerEmail}
              onChange={(event) => onChange({ ...draft, ownerEmail: event.target.value })}
              placeholder="alex@example.com"
              className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
            />
          </div>

          <div>
            <label
              htmlFor={`${idPrefix}-owner-role`}
              className="block text-sm font-medium text-slate-800"
            >
              Owner role
            </label>
            <input
              id={`${idPrefix}-owner-role`}
              type="text"
              disabled={disabled}
              value={draft.ownerRole}
              onChange={(event) => onChange({ ...draft, ownerRole: event.target.value })}
              placeholder="Platform Lead"
              className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
            />
          </div>
        </div>
      </fieldset>
    </div>
  );
}
