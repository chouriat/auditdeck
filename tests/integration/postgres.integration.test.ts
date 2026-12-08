import net from 'node:net';

import { describe, expect, it } from 'vitest';

const databaseUrl = process.env.DATABASE_URL;
const isCI = Boolean(process.env.CI);

function probePostgresSslHandshake(connectionString: string): Promise<string> {
  const parsed = new URL(connectionString);
  const host = parsed.hostname || '127.0.0.1';
  const port = parsed.port ? Number(parsed.port) : 5432;

  // PostgreSQL SSLRequest packet: Int32(8) length + Int32(80877103) SSLRequest code
  const sslRequestPacket = Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);

  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    socket.setTimeout(5_000);

    socket.once('connect', () => {
      socket.write(sslRequestPacket);
    });

    socket.once('data', (chunk) => {
      const responseChar =
        typeof chunk === 'string' ? chunk.slice(0, 1) : chunk.toString('ascii', 0, 1);
      socket.destroy();
      resolve(responseChar);
    });

    socket.once('timeout', () => {
      socket.destroy();
      reject(new Error(`Timed out connecting to PostgreSQL at ${host}:${port}`));
    });

    socket.once('error', (err) => {
      socket.destroy();
      reject(err);
    });
  });
}

describe.skipIf(!isCI && !databaseUrl)('PostgreSQL integration smoke check', () => {
  it('completes a PostgreSQL wire-protocol handshake against DATABASE_URL', async () => {
    expect(databaseUrl, 'DATABASE_URL must be defined in CI integration tests').toBeDefined();
    const reply = await probePostgresSslHandshake(databaseUrl!);
    expect(['S', 'N']).toContain(reply);
  });
});
