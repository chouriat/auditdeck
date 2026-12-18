export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { EnvValidationError, getEnv } = await import('./env');
    try {
      getEnv();
    } catch (error) {
      if (error instanceof EnvValidationError) {
        console.error(error.message);
        process.exit(1);
      }
      throw error;
    }

    if (process.env.NEXT_PHASE !== 'phase-production-build') {
      const { ensureSystemCatalogSeeded } = await import('./server/services/templates');
      await ensureSystemCatalogSeeded();

      if (process.env.REPORT_PDF_MODE === 'worker') {
        const { startReportPdfWorker } = await import('./server/services/report-pdf-worker');
        startReportPdfWorker();
        console.info(JSON.stringify({ level: 'info', event: 'report.pdf_worker_started' }));
      }
    }
  }
}
