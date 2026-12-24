import { normalizeHostname, parseIpv4 } from '@auditdeck/core';

import { type AttachedContainer, type Docker } from './docker.js';

export const GATE_IMAGE = 'auditdeck/scan-gate:local';
/** Marks everything a run creates, so a restart can find what a crash left behind. */
export const SCAN_LABEL = 'com.auditdeck.scan=true';
/** The unprivileged user inside every tool container. */
export const TOOL_USER = '10001:10001';
export const WORK_DIR = '/work';

export interface GateRoute {
  readonly host: string;
  readonly address: string;
  /** `all` is for a port scan only. */
  readonly ports: readonly number[] | 'all';
}

export class GateError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'GateError';
  }
}

function assertRoute(route: GateRoute): void {
  const portsOk =
    route.ports === 'all' ||
    (route.ports.length > 0 &&
      route.ports.every((port) => Number.isInteger(port) && port >= 1 && port <= 65_535));
  if (normalizeHostname(route.host) !== route.host || !parseIpv4(route.address) || !portsOk) {
    throw new GateError('Not an approved host, address or port');
  }
}

/**
 * The firewall, written the way `nft list` prints it, so that it can be compared after loading.
 * Everything that is not listed is dropped: other addresses and ports, UDP, DNS, ICMP and IPv6.
 */
export function buildGateRules(routes: readonly GateRoute[]): string {
  const byAddress = new Map<string, Set<number> | 'all'>();
  for (const route of routes) {
    assertRoute(route);
    const known = byAddress.get(route.address);
    if (route.ports === 'all' || known === 'all') {
      byAddress.set(route.address, 'all');
    } else {
      byAddress.set(route.address, new Set([...(known ?? []), ...route.ports]));
    }
  }
  if (byAddress.size === 0) {
    throw new GateError('No approved address');
  }
  const allowed = [...byAddress].map(([address, ports]) => {
    const list = ports === 'all' ? [] : [...ports].sort((a, b) => a - b);
    const match =
      ports === 'all' ? '1-65535' : list.length === 1 ? String(list[0]) : `{ ${list.join(', ')} }`;
    return `\t\tip daddr ${address} tcp dport ${match} accept`;
  });
  return [
    'table inet gate {',
    '\tchain input {',
    '\t\ttype filter hook input priority filter; policy drop;',
    '\t\tiifname "lo" accept',
    '\t\tct state established,related accept',
    '\t}',
    '',
    '\tchain forward {',
    '\t\ttype filter hook forward priority filter; policy drop;',
    '\t}',
    '',
    '\tchain output {',
    '\t\ttype filter hook output priority filter; policy drop;',
    '\t\toifname "lo" accept',
    ...allowed,
    '\t}',
    '}',
    '',
  ].join('\n');
}

/** Loaded in one step. A refused connection ends at once, so the scanner does not wait for it. */
const CUT_RULES = [
  'flush chain inet gate output',
  'add rule inet gate output oifname "lo" accept',
  'add rule inet gate output meta l4proto tcp reject with tcp reset',
  '',
].join('\n');

function collapse(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

export interface GateOptions {
  readonly runId: string;
  readonly routes: readonly GateRoute[];
  /** Docker network with a way out. Tests use a private one. */
  readonly network: string;
}

function names(runId: string) {
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(runId)) {
    throw new GateError('Not a run id');
  }
  const base = `auditdeck-scan-${runId}`;
  return { gate: `${base}-gate`, tool: `${base}-tool`, work: `${base}-work`, disk: `${base}-disk` };
}

export function buildGateArgs(options: GateOptions): readonly string[] {
  const { gate, work } = names(options.runId);
  options.routes.forEach(assertRoute);
  return [
    'run',
    '--detach',
    '--pull',
    'never',
    '--name',
    gate,
    '--label',
    SCAN_LABEL,
    '--network',
    options.network,
    // Nothing listens there, so a name that is not in the hosts file cannot be looked up.
    '--dns',
    '127.0.0.1',
    ...options.routes.flatMap((route) => ['--add-host', `${route.host}:${route.address}`]),
    '--cap-drop',
    'ALL',
    '--cap-add',
    'NET_ADMIN',
    '--security-opt',
    'no-new-privileges',
    '--read-only',
    '--tmpfs',
    '/run:size=1m',
    '--memory',
    '256m',
    '--pids-limit',
    '64',
    '--log-driver',
    'none',
    '--volume',
    `${work}:${WORK_DIR}`,
    GATE_IMAGE,
  ];
}

export interface ToolContainer {
  readonly image: string;
  readonly args: readonly string[];
  readonly entrypoint?: string;
  readonly memoryMb: number;
  /** Size of the in-memory home folder. */
  readonly homeMb: number;
  /** Mounts a disk folder that is deleted after the run, for a tool that needs more room. */
  readonly diskDir?: string;
  readonly env?: Readonly<Record<string, string>>;
}

export function buildToolArgs(runId: string, tool: ToolContainer): readonly string[] {
  const name = names(runId);
  return [
    'create',
    '--pull',
    'never',
    '--name',
    name.tool,
    '--label',
    SCAN_LABEL,
    // The gate's network, hosts file and firewall. The tool has no right to change any of them.
    '--network',
    `container:${name.gate}`,
    '--user',
    TOOL_USER,
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--read-only',
    '--tmpfs',
    `/home/scan:size=${tool.homeMb}m,uid=10001,gid=10001,mode=0700`,
    '--memory',
    `${tool.memoryMb}m`,
    '--memory-swap',
    `${tool.memoryMb}m`,
    '--cpus',
    '2',
    '--pids-limit',
    '512',
    '--no-healthcheck',
    '--log-driver',
    'none',
    '--env',
    'HOME=/home/scan',
    '--env',
    'TMPDIR=/home/scan',
    ...Object.entries(tool.env ?? {}).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
    '--volume',
    `${name.work}:${WORK_DIR}`,
    ...(tool.diskDir ? ['--volume', `${name.disk}:${tool.diskDir}`] : []),
    ...(tool.entrypoint ? ['--entrypoint', tool.entrypoint] : []),
    tool.image,
    ...tool.args,
  ];
}

/** An open gate: the only way a scanner can reach the network. */
export class Gate {
  private constructor(
    private readonly docker: Docker,
    private readonly runId: string,
  ) {}

  /** Creates the gate, loads the firewall and reads it back. Any difference is an error. */
  public static async open(docker: Docker, options: GateOptions): Promise<Gate> {
    const rules = buildGateRules(options.routes);
    const { gate, work } = names(options.runId);
    // The exchange folder lives in memory. It disappears with the gate.
    await docker.run([
      'volume',
      'create',
      '--label',
      SCAN_LABEL,
      '--driver',
      'local',
      '--opt',
      'type=tmpfs',
      '--opt',
      'device=tmpfs',
      '--opt',
      'o=size=64m,uid=10001,gid=10001,mode=0700',
      work,
    ]);
    await docker.run(buildGateArgs(options));
    await docker.run(['exec', '--interactive', gate, 'nft', '-f', '-'], { input: rules });
    const loaded = await docker.run(['exec', gate, 'nft', 'list', 'table', 'inet', 'gate']);
    if (collapse(loaded) !== collapse(rules)) {
      throw new GateError('The firewall is not what was asked for');
    }
    return new Gate(docker, options.runId);
  }

  /** Called after every good heartbeat. Without it the gate closes itself (images/gate). */
  public async keepOpen(): Promise<void> {
    await this.docker.run(['exec', names(this.runId).gate, 'touch', '/run/alive'], {
      timeoutMs: 5000,
    });
  }

  public async writeFile(fileName: string, content: string): Promise<void> {
    const { gate } = names(this.runId);
    await this.docker.run(
      ['exec', '--interactive', '--user', TOOL_USER, gate, 'tee', workPath(fileName)],
      { input: content, maxBytes: content.length * 4 + 1000 },
    );
  }

  /** Reads at most `maxBytes`. Null when the tool wrote no such file. */
  public async readFile(fileName: string, maxBytes: number): Promise<string | null> {
    const { gate } = names(this.runId);
    const exec = ['exec', '--user', TOOL_USER, gate];
    const listed = await this.docker.run([
      ...exec,
      'find',
      WORK_DIR,
      '-maxdepth',
      '1',
      '-type',
      'f',
      '-name',
      fileName,
    ]);
    if (listed.trim() !== workPath(fileName)) {
      return null;
    }
    return this.docker.run([...exec, 'head', '-c', String(maxBytes), workPath(fileName)], {
      maxBytes: maxBytes + 1000,
      timeoutMs: 60_000,
    });
  }

  public async startTool(
    tool: ToolContainer,
    onLine: (line: string) => void,
  ): Promise<AttachedContainer> {
    const name = names(this.runId);
    if (tool.diskDir) {
      await this.docker.run(['volume', 'create', '--label', SCAN_LABEL, name.disk]);
    }
    await this.docker.run(buildToolArgs(this.runId, tool));
    return this.docker.startAttached(name.tool, onLine);
  }

  /** Refuses all traffic, also on open connections. The scanner itself keeps running. */
  public async cutTraffic(): Promise<void> {
    await this.docker.run(['exec', '--interactive', names(this.runId).gate, 'nft', '-f', '-'], {
      input: CUT_RULES,
      timeoutMs: 10_000,
    });
  }

  public async killTool(): Promise<void> {
    await this.docker.kill(names(this.runId).tool);
  }
}

function workPath(fileName: string): string {
  if (!/^[a-z][a-z0-9.-]{0,60}$/.test(fileName)) {
    throw new GateError('Not a file name');
  }
  return `${WORK_DIR}/${fileName}`;
}

/** Removes every container and volume of every scan. Throws when something is left behind. */
export async function removeScanLeftovers(docker: Docker): Promise<number> {
  const filter = ['--quiet', '--filter', `label=${SCAN_LABEL}`];
  const list = async (args: readonly string[]) =>
    (await docker.run(args)).split('\n').filter((id) => id.trim().length > 0);

  const containers = await list(['ps', '--all', ...filter]);
  for (const id of containers) {
    // "Already being removed" also counts as an error, so the final check below decides.
    await docker.run(['rm', '--force', '--volumes', id]).catch(() => undefined);
  }
  const volumes = await list(['volume', 'ls', ...filter]);
  for (const id of volumes) {
    await docker.run(['volume', 'rm', '--force', id]).catch(() => undefined);
  }
  if (
    (await list(['ps', '--all', ...filter])).length > 0 ||
    (await list(['volume', 'ls', ...filter])).length > 0
  ) {
    throw new GateError('A container or volume of an earlier scan could not be removed');
  }
  return containers.length;
}
