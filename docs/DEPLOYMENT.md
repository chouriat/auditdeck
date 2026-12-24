# Deploying AuditDeck

AuditDeck holds vulnerability data, evidence and client reports, so a deployment has to pass the
same checklist it sells: TLS everywhere, strict security headers, private object storage, tested
backups. This guide gives two supported paths.

|             | **A. Single VPS** (recommended to start)                                        | **B. Vercel + managed services**                                                                        |
| ----------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Runs        | `web`, `pdf-worker`, PostgreSQL, MinIO, Caddy on one server with Docker Compose | Next.js on Vercel, Neon or Supabase Postgres, Cloudflare R2, PDF worker on a small container host       |
| Cost        | One VPS (2 vCPU, 4 GB RAM, 40 GB disk)                                          | Free tiers to start; several bills to watch                                                             |
| You operate | OS updates, Docker, backups (scripts provided)                                  | Almost nothing, but backups span three vendors                                                          |
| Limits      | Scale up the box                                                                | Login and sign-up rate limits are per serverless instance (in memory), so they are weaker than on a VPS |

Both paths use the same image (`Dockerfile`), built on the official Playwright image so Chromium
for report PDFs is included and matches the locked Playwright version.

## How PDF rendering is split

Reports are rendered to PDF by headless Chromium. Chromium does not fit well in a serverless
function, so the app has three modes, set with `REPORT_PDF_MODE`:

| Mode               | Behaviour                                                                                                                  | Used by                       |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| `inline` (default) | The web process renders on publish and on first download                                                                   | Local development, CI         |
| `deferred`         | The web process never launches Chromium. A download waits up to 25 s for the worker, then answers `503` with `Retry-After` | Public web tier on both paths |
| `worker`           | Renders, and every 5 s sweeps the database for published reports without a PDF                                             | The `pdf-worker` service      |

The worker loads the report HTML from itself (`REPORT_RENDER_BASE_URL=http://127.0.0.1:3000`)
with a signed, short-lived render token, with JavaScript disabled and every other URL blocked. It
needs the same `DATABASE_URL`, `S3_*` and `BETTER_AUTH_SECRET` as the web tier, and no inbound
traffic: do not expose it publicly.

---

## Path A: single VPS with Docker Compose

Files: `deploy/vps/` (`docker-compose.yml`, `Caddyfile`, `production.env.example`, `backup.sh`,
`restore.sh`, `restore-test.sh`).

### 1. Prepare the server

- Ubuntu 24.04 LTS (or any distribution with Docker Engine 24+ and the Compose plugin).
- Firewall: allow 22 (SSH, keys only), 80 and 443. Nothing else.
- Unattended security upgrades on (`sudo apt install unattended-upgrades`).
- Two DNS records pointing at the server: the app (e.g. `audit.example.com`) and evidence
  storage (e.g. `files.audit.example.com`). Browsers upload evidence straight to the second one.

### 2. Configure

```bash
git clone https://github.com/<you>/auditdeck.git /opt/auditdeck
cd /opt/auditdeck/deploy/vps
cp production.env.example .env && chmod 600 .env
```

Fill in every value in `.env`. Generate secrets with `openssl rand -base64 32` (auth secret) and
`openssl rand -hex 24` (database and storage passwords). The app refuses to start with
development placeholders. You need an SMTP provider for invitations and password resets.

### 3. Start

```bash
docker compose up -d --build
docker compose ps        # web healthy, migrate and minio-init exited 0
```

On the first start Caddy obtains TLS certificates, `migrate` applies database migrations,
`minio-init` creates the private `evidence` bucket (with versioning and a 1-day expiry for
abandoned uploads), and the web app seeds the system checklist templates.

Open `https://audit.example.com/sign-up`, create the first organization and enable MFA.

### 4. Check the live security headers

```bash
node scripts/check-security-headers.mjs https://audit.example.com
```

It checks `/`, `/sign-in`, `/sign-up` and `/api/v1/me` for CSP, HSTS, X-Frame-Options,
X-Content-Type-Options, Referrer-Policy and Permissions-Policy, cookie flags, version leaks and
the HTTP to HTTPS redirect, and prints a grade using securityheaders.com's method. Expected:
**Grade A** (the only warning is `style-src 'unsafe-inline'`, which keeps it from A+). Then
confirm on <https://securityheaders.com> and <https://www.ssllabs.com/ssltest/>.

### 5. Updates

```bash
cd /opt/auditdeck && git pull
cd deploy/vps && ./backup.sh && docker compose up -d --build
```

Migrations run automatically before the new web and worker containers start.

### 6. Backups (checklist area 9)

`backup.sh` takes a `pg_dump` (custom format, verified with `pg_restore --list`, SHA-256 written
next to it), mirrors the evidence bucket to `BACKUP_DIR/evidence`, prunes dumps older than
`BACKUP_RETENTION_DAYS`, and, when `BACKUP_S3_URL` is set, copies both off-site to any
S3-compatible bucket. Keep an off-site copy: a backup on the same disk does not survive losing
the server.

```cron
# /etc/cron.d/auditdeck (as root)
15 2 * * * root /opt/auditdeck/deploy/vps/backup.sh >> /var/log/auditdeck-backup.log 2>&1
30 3 1 * * root /opt/auditdeck/deploy/vps/restore-test.sh >> /var/log/auditdeck-restore-test.log 2>&1
```

- **Restore drill** (`restore-test.sh`, monthly): restores the newest dump into a throwaway
  PostgreSQL container, prints row counts next to production's, and fails if any evidence file
  referenced by the dump is missing from the mirror. Production is not touched.
- **Real restore** (`restore.sh <dump>`): asks you to type `RESTORE`, stops `web` and
  `pdf-worker`, restores the database in one transaction and the evidence mirror, then starts
  everything again.
- Targets: RPO 24 h (nightly dump; bucket versioning keeps 30 days of overwritten or deleted
  evidence in between), RTO under 1 h on a new server (install Docker, copy `.env` and the
  backup folder, `docker compose up -d`, `./restore.sh`).

Report PDFs and HTML in the bucket under `reports/` can be regenerated: the worker re-renders any
published report whose PDF is missing.

### Notes

- Chromium runs without its own Linux sandbox inside Docker (the worker logs
  `report.pdf_chromium_sandbox_fallback` once per render). The renderer only loads AuditDeck's own
  report HTML, with JavaScript disabled and every other request blocked, in a container with no
  published ports.
- `TRUSTED_PROXY_HOPS` is `1` because Caddy is the only proxy. If you add a CDN in front of
  Caddy, raise it to `2`, or rate limits will key on the CDN's address.

### Variant: a server that already runs Coolify

If Coolify (and its Traefik proxy) already owns ports 80 and 443, use `docker-compose.coolify.yml`
at the repository root instead of `deploy/vps/`. It is the same stack, except that Caddy
(`router`, built from `deploy/coolify/`) publishes no ports and serves plain HTTP behind Traefik,
which issues the certificates.

1. Coolify: **New resource → Public repository**, build pack **Docker Compose**, base directory
   `/`, compose file `/docker-compose.coolify.yml`.
2. Domains: give only the `router` service both names on port 80, e.g.
   `https://auditdeck.org:80,https://files.auditdeck.org:80`.
3. Environment variables: the same values as `production.env.example`, without `ACME_EMAIL`.
   `TRUSTED_PROXY_HOPS` defaults to `2` (Traefik and Caddy).
4. Deploy. `migrate` and `minio-init` exit after their job and are excluded from Coolify's
   health status.

Backups: use `deploy/coolify/backup.sh` and `deploy/coolify/restore-test.sh`. They find the
running containers by the Coolify app UUID and read their settings from Coolify's environment
(`/data/coolify/applications/<uuid>/.env`), so the off-site keys (`BACKUP_S3_URL`,
`BACKUP_S3_BUCKET`, `BACKUP_S3_ACCESS_KEY_ID`, `BACKUP_S3_SECRET_ACCESS_KEY`) are entered in
Coolify like every other secret. Install them as root and schedule them:

```bash
install -m 700 deploy/coolify/backup.sh /usr/local/sbin/auditdeck-backup.sh
install -m 700 deploy/coolify/restore-test.sh /usr/local/sbin/auditdeck-restore-test.sh
```

```cron
# /etc/cron.d/auditdeck (as root)
15 2 * * * root /usr/local/sbin/auditdeck-backup.sh <app-uuid> >> /var/log/auditdeck-backup.log 2>&1
30 3 1 * * root /usr/local/sbin/auditdeck-restore-test.sh <app-uuid> >> /var/log/auditdeck-restore-test.log 2>&1
```

Local copies go to `/var/backups/auditdeck` (dumps kept 14 days). Without `BACKUP_S3_URL` the
backup logs a warning: a copy on the same disk does not survive losing the server.

---

## Path B: Vercel + Neon/Supabase + Cloudflare R2 + PDF worker

### 1. Database (Neon or Supabase)

- Create a PostgreSQL 16+ project in the region closest to your Vercel functions.
- Copy two connection strings: the **pooled** one for the app (`DATABASE_URL` on Vercel and the
  worker) and the **direct** one for migrations.
- Apply migrations from your machine or CI with the direct string:

  ```bash
  DATABASE_URL='<direct connection string>' pnpm db:migrate
  ```

  Run this before every deploy that adds a migration.

### 2. Object storage (Cloudflare R2)

- Create a private bucket (e.g. `auditdeck-evidence`) and an API token with Object Read & Write on
  that bucket only.
- Add a CORS rule so browsers can upload: allowed origin `https://<your app domain>`, methods
  `PUT` and `GET`, headers `content-type` and `content-length`, max age 3600.
- Add lifecycle rules: delete objects under `uploads/` after 1 day (abandoned uploads).
- Settings for AuditDeck: `S3_ENDPOINT=https://<account id>.r2.cloudflarestorage.com`,
  `S3_REGION=auto`, `S3_FORCE_PATH_STYLE=true`, `S3_BUCKET`, `S3_ACCESS_KEY_ID`,
  `S3_SECRET_ACCESS_KEY` from the token.

### 3. Web tier on Vercel

- Import the repository. Root directory: `apps/web`. Framework: Next.js.
- Build command: `cd ../.. && pnpm --filter "./packages/*" -r run build && pnpm --filter @auditdeck/web run build`
- Environment variables (Production): every variable in `.env.example`, with
  `NODE_ENV=production`, `APP_URL` and `BETTER_AUTH_URL` set to the production URL,
  `TRUSTED_PROXY_HOPS=1` (Vercel overwrites `X-Forwarded-For` with the client address),
  `REPORT_PDF_MODE=deferred`, `REPORT_RENDER_BASE_URL` empty.
- Add your domain; Vercel issues the certificate.

### 4. PDF worker

Run the same image on any small always-on container host (Fly.io, Railway, Render, a 1 GB VPS):

```bash
docker build -t auditdeck .
docker run -d --restart unless-stopped --env-file worker.env auditdeck
```

`worker.env` holds the same values as Vercel, except `REPORT_PDF_MODE=worker` and
`REPORT_RENDER_BASE_URL=http://127.0.0.1:3000`. It needs 1 GB of memory and no public port.

### 5. Backups

- **Database:** use the provider's point-in-time restore, and check the restore window on your
  plan (free plans keep only a short history). Also take a nightly logical dump that you keep
  elsewhere, from any machine with Docker:

  ```bash
  docker run --rm -e PGURL="$DIRECT_DATABASE_URL" -v "$PWD/backups:/b" postgres:16-alpine \
    sh -c 'pg_dump --format=custom --no-owner "$PGURL" > /b/auditdeck-$(date -u +%Y%m%dT%H%M%SZ).dump'
  ```

- **Evidence:** R2 has no point-in-time restore. Mirror the bucket nightly to a bucket at another
  provider (for example with `mc mirror`, as `deploy/vps/backup.sh` does).
- Run a restore drill monthly: restore the newest dump into a scratch database (a Neon branch
  works) and compare row counts, as `deploy/vps/restore-test.sh` does.

### 6. Check the live security headers

Same as path A, step 4.

---

## AI drafts (optional)

AI drafts of the summary overview and remediation text are off by default. To offer them, set
`AI_PROVIDER=anthropic` and `ANTHROPIC_API_KEY` on the web tier (optionally `AI_MODEL`; the default
is `claude-opus-5-5`), then an Owner switches on "Let AI draft summary and remediation text" in
Settings. Only finding text is sent to the Claude API, never evidence files. The web tier needs
outbound HTTPS to `api.anthropic.com`. Drafts are labelled until a person edits or approves them, and
a report cannot be published while any draft is unreviewed.

## Built-in scanning (optional)

Built-in automated scanning is off by default. It needs a separate server that does nothing else:
`deploy/scan-server/README.md` explains how to choose and install it. Never run it on the host that
runs AuditDeck.

On the web tier, set all three:

| Variable            | Value                                                                                                                            |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `SCAN_SOURCE_IP`    | The scan server's fixed public IPv4 address. Turning on scanning in the rules of engagement offers to add it to the signed list. |
| `SCAN_WORKER_TOKEN` | A secret shared with the scan server: `openssl rand -hex 32`. Without it, the scan server's routes answer 404.                   |
| `SCAN_ORG_IDS`      | Comma-separated ids of the organizations that may scan. Sign-up is open, so nobody can scan until the operator lists them here.  |

Optional, for scans behind a login: `SCAN_WORKER_PUBLIC_KEY`, the public key of the scan server as
one line of base64. `deploy/scan-server/README.md` shows how to make the key pair. The private key
stays on the scan server, so AuditDeck cannot read what it encrypted. Without the public key, the
rest of scanning works as usual.

To find an organization's id, run this on the server: `SELECT id, name FROM "Organization";`.
Removing an organization from the list stops its running scan within seconds. The scan server calls
AuditDeck; AuditDeck never calls the scan server.

## Before go-live checklist

- [ ] `.env` / Vercel variables filled, no development values, `.env` mode 600
- [ ] `node scripts/check-security-headers.mjs https://<domain>` prints Grade A; SSL Labs A or better
- [ ] First owner signed up and enrolled MFA; sign-up of further organizations is what you want
- [ ] Publish a test report; its PDF downloads (proves the worker, storage and render token)
- [ ] Upload a screenshot as evidence and download it (proves storage CORS and presigned URLs)
- [ ] `backup.sh` ran, off-site copy present, `restore-test.sh` passed
- [ ] Monitoring: uptime check on `/sign-in`, alerts on container restarts and backup log errors
