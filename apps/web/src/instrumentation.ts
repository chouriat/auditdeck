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
    }
  }
}
