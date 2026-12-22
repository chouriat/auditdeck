'use client';

import {
  HttpMethodValues,
  MAX_FINDING_LOCATIONS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  MAX_SINGLE_LINE_TEXT_LENGTH,
  type FindingLocation,
  type HttpMethod,
} from '@auditdeck/core';

export interface EditableFindingLocation {
  readonly rowKey: string;
  readonly method: HttpMethod | '';
  readonly url: string;
  readonly parameter: string;
}

let nextLocationRowCounter = 1;

export function createBlankEditableLocation(): EditableFindingLocation {
  const rowKey = `loc-${nextLocationRowCounter}`;
  nextLocationRowCounter += 1;
  return {
    rowKey,
    method: '',
    url: '',
    parameter: '',
  };
}

export function toEditableFindingLocations(
  locations: readonly FindingLocation[] | undefined,
): readonly EditableFindingLocation[] {
  if (!locations || locations.length === 0) {
    return [];
  }
  return locations.map((loc) => {
    const rowKey = `loc-${nextLocationRowCounter}`;
    nextLocationRowCounter += 1;
    return {
      rowKey,
      method: loc.method ?? '',
      url: loc.url,
      parameter: loc.parameter ?? '',
    };
  });
}

export interface FindingProofSectionProps {
  readonly cweId: string;
  readonly onCweIdChange: (nextCweId: string) => void;
  readonly locations: readonly EditableFindingLocation[];
  readonly onLocationsChange: (nextLocations: readonly EditableFindingLocation[]) => void;
  readonly proofRequest: string;
  readonly onProofRequestChange: (nextProofRequest: string) => void;
  readonly proofResponse: string;
  readonly onProofResponseChange: (nextProofResponse: string) => void;
  readonly disabled: boolean;
}

export function FindingProofSection({
  cweId,
  onCweIdChange,
  locations,
  onLocationsChange,
  proofRequest,
  onProofRequestChange,
  proofResponse,
  onProofResponseChange,
  disabled,
}: FindingProofSectionProps) {
  function handleAddLocation() {
    if (disabled || locations.length >= MAX_FINDING_LOCATIONS) {
      return;
    }
    onLocationsChange([...locations, createBlankEditableLocation()]);
  }

  function handleUpdateLocation(
    index: number,
    patch: Partial<Omit<EditableFindingLocation, 'rowKey'>>,
  ) {
    if (disabled) {
      return;
    }
    onLocationsChange(locations.map((row, idx) => (idx === index ? { ...row, ...patch } : row)));
  }

  function handleRemoveLocation(index: number) {
    if (disabled) {
      return;
    }
    onLocationsChange(locations.filter((_, idx) => idx !== index));
  }

  return (
    <section
      aria-label="Weakness classification, affected locations, and HTTP proof"
      data-testid="finding-proof-section"
      className="space-y-4 rounded-xl border border-slate-200 bg-slate-50/70 p-4"
    >
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="finding-cwe-input" className="block text-xs font-semibold text-slate-800">
            Weakness identifier (CWE, optional)
          </label>
          <input
            id="finding-cwe-input"
            type="text"
            disabled={disabled}
            value={cweId}
            data-testid="finding-cwe-input"
            onChange={(event) => onCweIdChange(event.target.value)}
            placeholder="e.g. CWE-89"
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          />
          <p className="mt-1 text-xs text-slate-700">
            Use the CWE identifier format, such as CWE-89 or CWE-352.
          </p>
        </div>
      </div>

      {/* Affected locations */}
      <div className="space-y-2.5 rounded-lg border border-slate-200 bg-white p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-xs font-semibold text-slate-900">
              Affected locations ({locations.length}/{MAX_FINDING_LOCATIONS})
            </h4>
            <p className="text-xs text-slate-700">
              Record exact endpoints, relative paths, HTTP methods, and vulnerable parameters as
              plain text.
            </p>
          </div>

          <button
            type="button"
            disabled={disabled || locations.length >= MAX_FINDING_LOCATIONS}
            data-testid="finding-add-location-btn"
            onClick={handleAddLocation}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Add location
          </button>
        </div>

        {locations.length === 0 ? (
          <p
            data-testid="finding-locations-empty"
            className="rounded border border-dashed border-slate-300 bg-slate-50 px-3 py-3 text-xs text-slate-700"
          >
            No specific endpoints or parameters recorded yet.
          </p>
        ) : (
          <ul data-testid="finding-locations-list" className="space-y-2">
            {locations.map((row, index) => {
              const methodId = `finding-location-method-${row.rowKey}`;
              const urlId = `finding-location-url-${row.rowKey}`;
              const paramId = `finding-location-parameter-${row.rowKey}`;
              return (
                <li
                  key={row.rowKey}
                  data-testid={`finding-location-row-${index}`}
                  className="grid gap-2 rounded-lg border border-slate-200 bg-slate-50 p-2.5 sm:grid-cols-12 sm:items-end"
                >
                  <div className="sm:col-span-2">
                    <label
                      htmlFor={methodId}
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Method
                    </label>
                    <select
                      id={methodId}
                      disabled={disabled}
                      value={row.method}
                      data-testid={`finding-location-method-${index}`}
                      onChange={(event) =>
                        handleUpdateLocation(index, {
                          method: event.target.value as HttpMethod | '',
                        })
                      }
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 font-mono text-xs text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      <option value="">Any</option>
                      {HttpMethodValues.map((method) => (
                        <option key={method} value={method}>
                          {method}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="sm:col-span-5">
                    <label htmlFor={urlId} className="block text-xs font-semibold text-slate-800">
                      URL or path *
                    </label>
                    <input
                      id={urlId}
                      type="text"
                      maxLength={MAX_SINGLE_LINE_TEXT_LENGTH}
                      disabled={disabled}
                      value={row.url}
                      data-testid={`finding-location-url-${index}`}
                      onChange={(event) => handleUpdateLocation(index, { url: event.target.value })}
                      placeholder="/api/v1/orders or https://portal.example/search"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>

                  <div className="sm:col-span-3">
                    <label htmlFor={paramId} className="block text-xs font-semibold text-slate-800">
                      Parameter
                    </label>
                    <input
                      id={paramId}
                      type="text"
                      maxLength={MAX_SHORT_TEXT_LENGTH}
                      disabled={disabled}
                      value={row.parameter}
                      data-testid={`finding-location-parameter-${index}`}
                      onChange={(event) =>
                        handleUpdateLocation(index, { parameter: event.target.value })
                      }
                      placeholder="e.g. orderId"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>

                  <div className="sm:col-span-2 sm:flex sm:justify-end">
                    <button
                      type="button"
                      disabled={disabled}
                      aria-label={`Remove location ${index + 1}`}
                      data-testid={`finding-remove-location-${index}`}
                      onClick={() => handleRemoveLocation(index)}
                      className="w-full rounded-lg border border-rose-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-rose-900 hover:bg-rose-50 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 sm:w-auto"
                    >
                      Remove
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* HTTP Request and Response Proof */}
      <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-3">
        <div className="space-y-1">
          <h4 className="text-xs font-semibold text-slate-900">
            HTTP request and response proof (optional)
          </h4>
          <p
            data-testid="finding-proof-redaction-notice"
            className="rounded-lg border border-amber-300 bg-amber-50/70 px-3 py-2 text-xs text-amber-950"
          >
            On save, the server automatically replaces{' '}
            <code className="font-mono font-semibold">Authorization</code>,{' '}
            <code className="font-mono font-semibold">Proxy-Authorization</code>,{' '}
            <code className="font-mono font-semibold">Cookie</code>,{' '}
            <code className="font-mono font-semibold">Set-Cookie</code>, and{' '}
            <code className="font-mono font-semibold">X-Api-Key</code> header values with{' '}
            <code className="font-mono font-semibold">[redacted]</code>. Secrets elsewhere — such as
            in a <code className="font-mono font-semibold">curl -H &apos;...&apos;</code> command, a
            URL, or the request and response bodies — are not replaced; remove them and any personal
            data before saving.
          </p>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor="finding-proof-request-input"
              className="block text-xs font-semibold text-slate-800"
            >
              HTTP request (plain text)
            </label>
            <textarea
              id="finding-proof-request-input"
              rows={5}
              maxLength={MAX_LONG_TEXT_LENGTH}
              disabled={disabled}
              value={proofRequest}
              data-testid="finding-proof-request-input"
              onChange={(event) => onProofRequestChange(event.target.value)}
              placeholder={
                'POST /api/v1/orders HTTP/1.1\nHost: target.example\nContent-Type: application/json\n\n{"orderId":"1002"}'
              }
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="finding-proof-response-input"
              className="block text-xs font-semibold text-slate-800"
            >
              HTTP response (plain text)
            </label>
            <textarea
              id="finding-proof-response-input"
              rows={5}
              maxLength={MAX_LONG_TEXT_LENGTH}
              disabled={disabled}
              value={proofResponse}
              data-testid="finding-proof-response-input"
              onChange={(event) => onProofResponseChange(event.target.value)}
              placeholder={
                'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"owner":"other-tenant"}'
              }
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>
        </div>
      </div>
    </section>
  );
}
