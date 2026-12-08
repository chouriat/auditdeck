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
  }
}
