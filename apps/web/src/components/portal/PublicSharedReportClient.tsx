'use client';

import { useState } from 'react';

import { type PublicSharedReportResponse } from '@auditdeck/api-client';
import { formatDisplayReportTitle, formatHumanDateOrDateTime } from '@auditdeck/report';

import { ReportModelDocumentView } from '../audits/workspace/ReportModelDocumentView';

export interface PublicSharedReportClientProps {
  readonly appName: string;
  readonly sharedReport: PublicSharedReportResponse;
}

export function PublicSharedReportClient({ appName, sharedReport }: PublicSharedReportClientProps) {
  const [viewMode, setViewMode] = useState<'formatted' | 'markdown'>('formatted');

  return (
    <div className="min-h-screen bg-slate-50">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div>
            <p className="text-sm font-semibold text-slate-900">{appName}</p>
            <p className="text-xs text-slate-700">
              Shared by <strong>{sharedReport.organizationName}</strong> · Snapshot v
              {sharedReport.version} · Link expires{' '}
              <span>{formatHumanDateOrDateTime(sharedReport.expiresAt)}</span>
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <a
              href={sharedReport.markdownDownloadUrl}
              download
              data-testid="public-share-download-md"
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Download Markdown (.md)
            </a>
            <a
              href={sharedReport.pdfDownloadUrl}
              download
              data-testid="public-share-download-pdf"
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Download PDF (.pdf)
            </a>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-4 px-4 py-8 sm:px-6">
        <div className="space-y-1">
          <h1 className="text-3xl text-slate-900 sm:text-4xl">
            {formatDisplayReportTitle(sharedReport.model.title)}
          </h1>
          <p className="text-xs text-slate-700">
            Published {formatHumanDateOrDateTime(sharedReport.publishedAt)} · Read-only shared
            report snapshot.
          </p>
        </div>

        <section
          aria-label="Shared published report"
          data-testid="public-shared-report-view"
          className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              aria-pressed={viewMode === 'formatted'}
              data-testid="public-share-formatted-btn"
              onClick={() => setViewMode('formatted')}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                viewMode === 'formatted'
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-300 bg-white text-slate-900 hover:bg-slate-100'
              }`}
            >
              Formatted report
            </button>
            <button
              type="button"
              aria-pressed={viewMode === 'markdown'}
              data-testid="public-share-markdown-btn"
              onClick={() => setViewMode('markdown')}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                viewMode === 'markdown'
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-300 bg-white text-slate-900 hover:bg-slate-100'
              }`}
            >
              Markdown source (.md)
            </button>
          </div>

          {viewMode === 'formatted' ? (
            <ReportModelDocumentView model={sharedReport.model} />
          ) : (
            <pre
              data-testid="public-share-markdown-source"
              className="max-h-[720px] overflow-auto rounded-xl border border-slate-300 bg-slate-50 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-slate-900"
            >
              {sharedReport.markdown}
            </pre>
          )}
        </section>
      </main>
    </div>
  );
}
