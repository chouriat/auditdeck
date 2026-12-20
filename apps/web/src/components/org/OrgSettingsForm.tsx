'use client';

import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import { ApiClientError, apiClient } from '@auditdeck/api-client';
import { type OrgSettings } from '@auditdeck/core';

export interface OrgSettingsFormProps {
  readonly initialSettings: OrgSettings;
  readonly canEdit: boolean;
}

type RetentionMode = 'keep' | 'days';

export function OrgSettingsForm({ initialSettings, canEdit }: OrgSettingsFormProps) {
  const router = useRouter();
  const [criticalDays, setCriticalDays] = useState(String(initialSettings.slaDays.CRITICAL));
  const [highDays, setHighDays] = useState(String(initialSettings.slaDays.HIGH));
  const [mediumDays, setMediumDays] = useState(String(initialSettings.slaDays.MEDIUM));
  const [lowDays, setLowDays] = useState(String(initialSettings.slaDays.LOW));
  const [reauditMonths, setReauditMonths] = useState(String(initialSettings.reauditMonths));
  const [retentionMode, setRetentionMode] = useState<RetentionMode>(
    initialSettings.evidenceRetentionDays === null ? 'keep' : 'days',
  );
  const [retentionDays, setRetentionDays] = useState(
    String(initialSettings.evidenceRetentionDays ?? 365),
  );
  const [requireMfaForAllMembers, setRequireMfaForAllMembers] = useState(
    initialSettings.requireMfaForAllMembers,
  );
  const [aiAssistEnabled, setAiAssistEnabled] = useState(initialSettings.aiAssistEnabled);
  const [pending, setPending] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [savedMessage, setSavedMessage] = useState<string | null>(null);

  function parsePositiveInt(raw: string): number | null {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      return null;
    }
    const num = Number.parseInt(trimmed, 10);
    return Number.isSafeInteger(num) && num >= 1 ? num : null;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEdit) {
      return;
    }
    setErrorMessage(null);
    setSavedMessage(null);

    const parsedCritical = parsePositiveInt(criticalDays);
    const parsedHigh = parsePositiveInt(highDays);
    const parsedMedium = parsePositiveInt(mediumDays);
    const parsedLow = parsePositiveInt(lowDays);
    if (!parsedCritical || !parsedHigh || !parsedMedium || !parsedLow) {
      setErrorMessage('Remediation SLA days must be positive whole numbers (1–3650).');
      return;
    }

    const parsedReaudit = parsePositiveInt(reauditMonths);
    if (!parsedReaudit || parsedReaudit > 60) {
      setErrorMessage('Periodic re-audit interval must be between 1 and 60 months.');
      return;
    }

    let resolvedRetention: number | null = null;
    if (retentionMode === 'days') {
      const parsedRetention = parsePositiveInt(retentionDays);
      if (!parsedRetention || parsedRetention > 3_650) {
        setErrorMessage('Evidence retention days must be between 1 and 3650.');
        return;
      }
      resolvedRetention = parsedRetention;
    }

    setPending(true);
    try {
      const updated = await apiClient.org.updateSettings({
        slaDays: {
          CRITICAL: parsedCritical,
          HIGH: parsedHigh,
          MEDIUM: parsedMedium,
          LOW: parsedLow,
        },
        reauditMonths: parsedReaudit,
        evidenceRetentionDays: resolvedRetention,
        requireMfaForAllMembers,
        aiAssistEnabled,
      });

      setCriticalDays(String(updated.settings.slaDays.CRITICAL));
      setHighDays(String(updated.settings.slaDays.HIGH));
      setMediumDays(String(updated.settings.slaDays.MEDIUM));
      setLowDays(String(updated.settings.slaDays.LOW));
      setReauditMonths(String(updated.settings.reauditMonths));
      setRetentionMode(updated.settings.evidenceRetentionDays === null ? 'keep' : 'days');
      if (updated.settings.evidenceRetentionDays !== null) {
        setRetentionDays(String(updated.settings.evidenceRetentionDays));
      }
      setRequireMfaForAllMembers(updated.settings.requireMfaForAllMembers);
      setAiAssistEnabled(updated.settings.aiAssistEnabled);
      setSavedMessage('Organization settings saved.');
      router.refresh();
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMessage(err.message);
      } else {
        setErrorMessage('Unable to save organization settings right now. Please try again.');
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <section
      aria-labelledby="org-policies-heading"
      className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="mb-5">
        <h2 id="org-policies-heading" className="text-lg font-semibold text-slate-900">
          Security &amp; audit policies
        </h2>
        <p className="mt-1 text-sm text-slate-600">
          Default remediation SLAs, periodic re-audit schedule, evidence retention, and
          organization-wide multi-factor authentication policy.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-6" noValidate>
        {errorMessage ? (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 text-sm text-red-900"
          >
            <span aria-hidden="true" className="font-bold">
              !
            </span>
            <span>{errorMessage}</span>
          </div>
        ) : null}

        {savedMessage ? (
          <div
            role="status"
            className="flex items-start gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-950"
          >
            <span aria-hidden="true" className="font-bold">
              ✓
            </span>
            <span>{savedMessage}</span>
          </div>
        ) : null}

        <fieldset disabled={!canEdit || pending} className="space-y-6">
          <div>
            <p className="text-sm font-medium text-slate-900">
              Remediation SLA targets (days from finding publication)
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-4">
              <div>
                <label htmlFor="sla-critical" className="block text-xs font-medium text-slate-700">
                  Critical SLA (days)
                </label>
                <input
                  id="sla-critical"
                  type="number"
                  min={1}
                  max={3650}
                  required
                  value={criticalDays}
                  onChange={(e) => setCriticalDays(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 disabled:bg-slate-100"
                />
              </div>

              <div>
                <label htmlFor="sla-high" className="block text-xs font-medium text-slate-700">
                  High SLA (days)
                </label>
                <input
                  id="sla-high"
                  type="number"
                  min={1}
                  max={3650}
                  required
                  value={highDays}
                  onChange={(e) => setHighDays(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 disabled:bg-slate-100"
                />
              </div>

              <div>
                <label htmlFor="sla-medium" className="block text-xs font-medium text-slate-700">
                  Medium SLA (days)
                </label>
                <input
                  id="sla-medium"
                  type="number"
                  min={1}
                  max={3650}
                  required
                  value={mediumDays}
                  onChange={(e) => setMediumDays(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 disabled:bg-slate-100"
                />
              </div>

              <div>
                <label htmlFor="sla-low" className="block text-xs font-medium text-slate-700">
                  Low SLA (days)
                </label>
                <input
                  id="sla-low"
                  type="number"
                  min={1}
                  max={3650}
                  required
                  value={lowDays}
                  onChange={(e) => setLowDays(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 disabled:bg-slate-100"
                />
              </div>
            </div>
          </div>

          <div className="grid gap-6 sm:grid-cols-2">
            <div>
              <label
                htmlFor="org-reaudit-months"
                className="block text-sm font-medium text-slate-900"
              >
                Periodic re-audit interval (months)
              </label>
              <input
                id="org-reaudit-months"
                type="number"
                min={1}
                max={60}
                required
                value={reauditMonths}
                onChange={(e) => setReauditMonths(e.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 disabled:bg-slate-100"
              />
              <p className="mt-1 text-xs text-slate-500">
                Used when proposing periodic follow-up schedules upon report publication (e.g. 12
                annual, 3 quarterly).
              </p>
            </div>

            <div>
              <label
                htmlFor="org-retention-mode"
                className="block text-sm font-medium text-slate-900"
              >
                Evidence retention policy
              </label>
              <div className="mt-1 flex gap-2">
                <select
                  id="org-retention-mode"
                  value={retentionMode}
                  onChange={(e) => setRetentionMode(e.target.value === 'days' ? 'days' : 'keep')}
                  className="block flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 disabled:bg-slate-100"
                >
                  <option value="keep">Keep evidence indefinitely</option>
                  <option value="days">Expire after fixed days</option>
                </select>

                {retentionMode === 'days' ? (
                  <div className="w-32">
                    <label htmlFor="org-retention-days" className="sr-only">
                      Evidence retention days
                    </label>
                    <input
                      id="org-retention-days"
                      aria-label="Evidence retention days"
                      type="number"
                      min={1}
                      max={3650}
                      required
                      value={retentionDays}
                      onChange={(e) => setRetentionDays(e.target.value)}
                      className="block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 disabled:bg-slate-100"
                    />
                  </div>
                ) : null}
              </div>
              <p className="mt-1 text-xs text-slate-500">
                Deleted audits always soft-delete for 30 days before permanent storage cleanup.
              </p>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
            <div className="flex items-start gap-3">
              <input
                id="org-require-mfa-all"
                type="checkbox"
                checked={requireMfaForAllMembers}
                onChange={(e) => setRequireMfaForAllMembers(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
              <div>
                <label
                  htmlFor="org-require-mfa-all"
                  className="block text-sm font-medium text-slate-900"
                >
                  Require multi-factor authentication (TOTP) for all members
                </label>
                <p className="mt-0.5 text-xs text-slate-600">
                  Owner and Lead Auditor accounts always require TOTP MFA. Enable this policy to
                  enforce MFA for Auditors and Viewers as well.
                </p>
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
            <div className="flex items-start gap-3">
              <input
                id="org-ai-assist"
                type="checkbox"
                checked={aiAssistEnabled}
                onChange={(e) => setAiAssistEnabled(e.target.checked)}
                data-testid="org-ai-assist-toggle"
                className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
              <div>
                <label htmlFor="org-ai-assist" className="block text-sm font-medium text-slate-900">
                  Let AI draft summary and remediation text
                </label>
                <p className="mt-0.5 text-xs text-slate-600">
                  Sends finding titles, descriptions and risk levels to the AI service. Evidence
                  files are never sent. Drafts are labelled until someone edits or approves them,
                  and a report can't be published while any draft is unreviewed.
                </p>
              </div>
            </div>
          </div>
        </fieldset>

        {canEdit ? (
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={pending}
              className="inline-flex items-center justify-center rounded-lg bg-brand px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
            >
              {pending ? 'Saving settings…' : 'Save settings'}
            </button>
          </div>
        ) : (
          <p className="text-xs text-slate-500">
            Only organization Owners can modify organization-wide policies.
          </p>
        )}
      </form>
    </section>
  );
}
