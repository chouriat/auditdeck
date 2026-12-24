/** Open ports found by naabu (FR-125): which ones are worth a finding, and what they normally are. */

export interface NotablePort {
  readonly severity: 'high' | 'medium';
  readonly service: string;
  /** Completes "This port is normally used for …". */
  readonly use: string;
}

const REMOTE_DATABASE = 'a database that only its own application should reach';

/**
 * Every other open port is listed and is not a finding: a website is meant to have open ports.
 */
export const NOTABLE_PORTS: ReadonlyMap<number, NotablePort> = new Map<number, NotablePort>([
  [
    23,
    {
      severity: 'high',
      service: 'Telnet',
      use: 'Telnet, a remote login that sends passwords as plain text',
    },
  ],
  [
    445,
    {
      severity: 'high',
      service: 'SMB',
      use: 'SMB, Windows file sharing that belongs on an internal network',
    },
  ],
  [
    2375,
    {
      severity: 'high',
      service: 'Docker',
      use: 'the Docker API without encryption, which gives full control over the server',
    },
  ],
  [
    6379,
    {
      severity: 'high',
      service: 'Redis',
      use: 'Redis, a data store that is often installed without a password',
    },
  ],
  [
    9200,
    {
      severity: 'high',
      service: 'Elasticsearch',
      use: 'Elasticsearch, a search database that is often installed without a password',
    },
  ],
  [
    11211,
    {
      severity: 'high',
      service: 'Memcached',
      use: 'Memcached, a cache that has no password by default',
    },
  ],
  [
    27017,
    {
      severity: 'high',
      service: 'MongoDB',
      use: 'MongoDB, a database that is sometimes installed without a password',
    },
  ],
  [
    21,
    {
      severity: 'medium',
      service: 'FTP',
      use: 'FTP, a file transfer that usually sends passwords as plain text',
    },
  ],
  [
    1433,
    {
      severity: 'medium',
      service: 'Microsoft SQL Server',
      use: `Microsoft SQL Server, ${REMOTE_DATABASE}`,
    },
  ],
  [1521, { severity: 'medium', service: 'Oracle', use: `Oracle, ${REMOTE_DATABASE}` }],
  [3306, { severity: 'medium', service: 'MySQL', use: `MySQL or MariaDB, ${REMOTE_DATABASE}` }],
  [
    3389,
    {
      severity: 'medium',
      service: 'Remote Desktop',
      use: 'Windows Remote Desktop, a common way in for attackers who guess passwords',
    },
  ],
  [5432, { severity: 'medium', service: 'PostgreSQL', use: `PostgreSQL, ${REMOTE_DATABASE}` }],
  [
    5900,
    {
      severity: 'medium',
      service: 'VNC',
      use: 'VNC, a screen sharing service with weak protection',
    },
  ],
]);

export interface OpenPort {
  /** Every approved host name on this address, or the address itself. Never empty. */
  readonly hosts: readonly string[];
  readonly port: number;
}

const HOST_PATTERN = /^[a-z0-9:][a-z0-9.:_-]{0,252}$/i;

/** One line of naabu's JSON lines, ours or straight from the tool. Null when it is not one. */
export function readOpenPort(record: Readonly<Record<string, unknown>>): OpenPort | null {
  const { port } = record;
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65_535) {
    return null;
  }
  const listed: readonly unknown[] = Array.isArray(record['hosts'])
    ? record['hosts']
    : [record['host'] || record['ip']];
  const hosts = listed.filter(
    (host): host is string => typeof host === 'string' && HOST_PATTERN.test(host),
  );
  return hosts.length > 0 ? { hosts: hosts.slice(0, 20), port } : null;
}

export interface OpenPortList {
  readonly hosts: readonly string[];
  readonly ports: readonly number[];
}

/** All open ports of a result, one entry per server, in order. */
export function listOpenPorts(output: string): readonly OpenPortList[] {
  const byServer = new Map<string, { hosts: readonly string[]; ports: Set<number> }>();
  for (const line of output.split('\n')) {
    let record: unknown;
    try {
      record = JSON.parse(line);
    } catch {
      continue;
    }
    const open =
      typeof record === 'object' && record !== null
        ? readOpenPort(record as Record<string, unknown>)
        : null;
    if (open) {
      const key = open.hosts.join(' ');
      const server = byServer.get(key) ?? { hosts: open.hosts, ports: new Set<number>() };
      server.ports.add(open.port);
      byServer.set(key, server);
    }
  }
  return [...byServer.values()].map(({ hosts, ports }) => ({
    hosts,
    ports: [...ports].sort((a, b) => a - b),
  }));
}

/** For example "6379 (Redis)". */
export function portLabel(port: number): string {
  const known = NOTABLE_PORTS.get(port);
  return known ? `${port} (${known.service})` : String(port);
}
