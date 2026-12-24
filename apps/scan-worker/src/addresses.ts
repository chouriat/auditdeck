import { Resolver } from 'node:dns/promises';

import { classifyIpAddress, normalizeHostname, parseIpv4 } from '@auditdeck/core';

export type LookupIpv4 = (host: string) => Promise<readonly string[]>;

/** A host has no IPv4 address, or one of its addresses must never be scanned. */
export class AddressRefusedError extends Error {
  public constructor() {
    super('A host has no address that can be scanned');
    this.name = 'AddressRefusedError';
  }
}

export const lookupIpv4: LookupIpv4 = (host) =>
  new Resolver({ timeout: 5000, tries: 2 }).resolve4(host);

/**
 * Looks up every host once, IPv4 only. If any answer is private, reserved or the scan server
 * itself, the whole run is refused, also when another answer would be fine. The address found here
 * is used for the whole run, so a later DNS change cannot move the scan to another server.
 */
export class AddressResolver {
  private readonly lookup: LookupIpv4;
  private readonly allowPrivateAddresses: boolean;

  public constructor(
    private readonly options: {
      readonly sourceIp: string;
      readonly lookup?: LookupIpv4;
      /** Only for tests on a private Docker network. Never read from the environment. */
      readonly allowPrivateAddresses?: boolean;
    },
  ) {
    this.lookup = options.lookup ?? lookupIpv4;
    this.allowPrivateAddresses = options.allowPrivateAddresses === true;
  }

  public async resolve(hosts: readonly string[]): Promise<ReadonlyMap<string, string>> {
    const result = new Map<string, string>();
    for (const host of hosts) {
      if (normalizeHostname(host) !== host) {
        throw new AddressRefusedError();
      }
      let answers: readonly string[];
      try {
        answers = await this.lookup(host);
      } catch {
        throw new AddressRefusedError();
      }
      const first = answers[0];
      if (first === undefined || !answers.every((address) => this.isAllowed(address))) {
        throw new AddressRefusedError();
      }
      result.set(host, first);
    }
    return result;
  }

  private isAllowed(address: string): boolean {
    if (!parseIpv4(address) || address === this.options.sourceIp) {
      return false;
    }
    return this.allowPrivateAddresses || classifyIpAddress(address).allowed;
  }
}
