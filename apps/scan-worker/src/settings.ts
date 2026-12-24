import { parseIpv4 } from '@auditdeck/core';

import { readPrivateKey } from './signed-in.js';

import type { KeyObject } from 'node:crypto';

export interface Settings {
  readonly auditDeckUrl: URL;
  readonly token: string;
  readonly sourceIp: string;
  /** Opens the header of a test account. Null when scans behind a login are not set up. */
  readonly privateKey: KeyObject | null;
}

export class SettingsError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'SettingsError';
  }
}

/** Reads the scan server's settings. Error messages name the setting and never repeat its value. */
export function readSettings(env: Readonly<Record<string, string | undefined>>): Settings {
  const read = (name: string): string => {
    const value = env[name]?.trim();
    if (!value) {
      throw new SettingsError(`${name} is not set`);
    }
    return value;
  };

  let auditDeckUrl: URL;
  try {
    auditDeckUrl = new URL(read('AUDITDECK_URL'));
  } catch (err) {
    throw err instanceof SettingsError ? err : new SettingsError('AUDITDECK_URL is not a URL');
  }
  if (auditDeckUrl.protocol !== 'https:') {
    throw new SettingsError('AUDITDECK_URL must start with https://');
  }
  if (auditDeckUrl.username || auditDeckUrl.password) {
    throw new SettingsError('AUDITDECK_URL must not contain a user name or password');
  }
  const token = read('SCAN_WORKER_TOKEN');
  if (token.length < 43) {
    throw new SettingsError('SCAN_WORKER_TOKEN is too short (openssl rand -hex 32)');
  }
  const sourceIp = read('SCAN_SOURCE_IP');
  if (!parseIpv4(sourceIp)) {
    throw new SettingsError('SCAN_SOURCE_IP must be an IPv4 address');
  }
  let privateKey: KeyObject | null = null;
  if (env.SCAN_WORKER_PRIVATE_KEY?.trim()) {
    try {
      privateKey = readPrivateKey(env.SCAN_WORKER_PRIVATE_KEY);
    } catch {
      throw new SettingsError('SCAN_WORKER_PRIVATE_KEY is not an RSA private key of 2048 bits');
    }
  }
  return { auditDeckUrl, token, sourceIp, privateKey };
}
