import net from 'node:net';

export interface CapturedEmailMessage {
  readonly recipients: readonly string[];
  readonly decodedBody: string;
}

export interface SmtpTestInbox {
  waitForInvitePath(recipientEmail: string, timeoutMs?: number): Promise<string>;
  close(): Promise<void>;
}

const MAILPIT_API_BASE = process.env.MAILPIT_API_URL ?? 'http://127.0.0.1:8025';
const SMTP_PORT = Number.parseInt(process.env.SMTP_PORT ?? '1025', 10);

function decodeQuotedPrintable(raw: string): string {
  return raw
    .replace(/=\r?\n/g, '')
    .replace(/=([0-9A-Fa-f]{2})/g, (_match, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
}

function extractAcceptInvitePath(text: string): string | null {
  const match = /https?:\/\/[^\s"'<>]+(\/accept-invite\?token=[A-Za-z0-9._%-]+)/.exec(text);
  return match?.[1] ?? null;
}

async function isMailpitAvailable(): Promise<boolean> {
  try {
    const res = await fetch(`${MAILPIT_API_BASE}/api/v1/info`, {
      signal: AbortSignal.timeout(1_500),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function pollMailpitForInvitePath(
  recipientEmail: string,
  timeoutMs: number,
): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  const targetEmail = recipientEmail.trim().toLowerCase();

  while (Date.now() < deadline) {
    const searchUrl = `${MAILPIT_API_BASE}/api/v1/search?query=${encodeURIComponent(`to:${targetEmail}`)}`;
    const searchRes = await fetch(searchUrl, { signal: AbortSignal.timeout(3_000) });
    if (searchRes.ok) {
      const payload = (await searchRes.json()) as {
        messages?: ReadonlyArray<{ ID: string }>;
      };
      const firstId = payload.messages?.[0]?.ID;
      if (firstId) {
        const msgRes = await fetch(
          `${MAILPIT_API_BASE}/api/v1/message/${encodeURIComponent(firstId)}`,
          { signal: AbortSignal.timeout(3_000) },
        );
        if (msgRes.ok) {
          const detail = (await msgRes.json()) as { Text?: string; HTML?: string };
          const path =
            extractAcceptInvitePath(detail.Text ?? '') ??
            extractAcceptInvitePath(detail.HTML ?? '');
          if (path) {
            return path;
          }
        }
      }
    }

    await new Promise((resolve) => setTimeout(resolve, 200));
  }

  throw new Error(`Timed out waiting for Mailpit invite email to ${recipientEmail}`);
}

/**
 * Connects to Mailpit (`127.0.0.1:8025`) when running in Docker Compose or GitHub Actions CI,
 * or starts a lightweight local RFC 5321 SMTP listener on `127.0.0.1:1025` when running E2E
 * locally without Docker.
 */
export async function startSmtpTestInbox(): Promise<SmtpTestInbox> {
  if (await isMailpitAvailable()) {
    return {
      waitForInvitePath(recipientEmail, timeoutMs = 10_000) {
        return pollMailpitForInvitePath(recipientEmail, timeoutMs);
      },
      async close() {
        // External Mailpit container stays up across tests.
      },
    };
  }

  const captured: CapturedEmailMessage[] = [];

  const server = net.createServer((socket) => {
    socket.setEncoding('utf8');
    let buffer = '';
    let inDataMode = false;
    let dataBuffer = '';
    let recipients: string[] = [];

    socket.write('220 localhost ESMTP AuditDeckTestSink\r\n');

    socket.on('data', (chunk: string) => {
      buffer += chunk;

      while (true) {
        if (inDataMode) {
          const endIdx = buffer.indexOf('\r\n.\r\n');
          if (endIdx === -1) {
            break;
          }
          dataBuffer += buffer.slice(0, endIdx);
          buffer = buffer.slice(endIdx + 5);
          inDataMode = false;

          captured.push({
            recipients: [...recipients],
            decodedBody: decodeQuotedPrintable(dataBuffer),
          });
          dataBuffer = '';
          socket.write('250 2.0.0 Ok: queued\r\n');
          continue;
        }

        const lineEnd = buffer.indexOf('\r\n');
        if (lineEnd === -1) {
          break;
        }
        const line = buffer.slice(0, lineEnd);
        buffer = buffer.slice(lineEnd + 2);
        const upper = line.toUpperCase();

        if (upper.startsWith('EHLO') || upper.startsWith('HELO')) {
          socket.write('250-localhost\r\n250 SIZE 10485760\r\n');
        } else if (upper.startsWith('MAIL FROM:')) {
          recipients = [];
          socket.write('250 2.1.0 Ok\r\n');
        } else if (upper.startsWith('RCPT TO:')) {
          const addrMatch = /<([^>]+)>/.exec(line);
          const addr = (addrMatch?.[1] ?? line.slice('RCPT TO:'.length)).trim().toLowerCase();
          recipients.push(addr);
          socket.write('250 2.1.5 Ok\r\n');
        } else if (upper === 'DATA') {
          inDataMode = true;
          dataBuffer = '';
          socket.write('354 End data with <CR><LF>.<CR><LF>\r\n');
        } else if (upper === 'RSET') {
          recipients = [];
          dataBuffer = '';
          socket.write('250 2.0.0 Ok\r\n');
        } else if (upper === 'NOOP') {
          socket.write('250 2.0.0 Ok\r\n');
        } else if (upper.startsWith('QUIT')) {
          socket.write('221 2.0.0 Bye\r\n');
          socket.end();
        } else {
          socket.write('250 2.0.0 Ok\r\n');
        }
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(SMTP_PORT, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  return {
    async waitForInvitePath(recipientEmail, timeoutMs = 10_000) {
      const deadline = Date.now() + timeoutMs;
      const target = recipientEmail.trim().toLowerCase();

      while (Date.now() < deadline) {
        const match = captured.find((msg) => msg.recipients.includes(target));
        if (match) {
          const invitePath = extractAcceptInvitePath(match.decodedBody);
          if (invitePath) {
            return invitePath;
          }
        }
        await new Promise((resolve) => setTimeout(resolve, 100));
      }

      throw new Error(`Timed out waiting for local SMTP invite email to ${recipientEmail}`);
    },
    async close() {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    },
  };
}
