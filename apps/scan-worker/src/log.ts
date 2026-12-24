/**
 * One JSON line per event. Values are run ids, codes and counts only: never a URL, a host's answer
 * or scanner output, because the logs outlive the run.
 */
export type LogValue = string | number | boolean | null;
export type Log = (event: string, values?: Readonly<Record<string, LogValue>>) => void;

export const consoleLog: Log = (event, values = {}) => {
  console.log(JSON.stringify({ at: new Date().toISOString(), event, ...values }));
};

/** The name of an error. Its message can hold a URL, so it never reaches the log. */
export function errorName(err: unknown): string {
  return err instanceof Error ? err.name : 'UnknownError';
}
