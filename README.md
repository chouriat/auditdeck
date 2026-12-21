# AuditDeck

A web app and an iOS/Android app that security auditors use to run checklist-based audits of websites, APIs and mobile apps.

- [Product spec](docs/SPEC.md)
- [Implementation plan](docs/PLAN.md)
- [Handoff: build and review process](docs/HANDOFF.md)
- [Deployment guide](docs/DEPLOYMENT.md)
- [Mobile app](docs/MOBILE.md)
- [Checklist templates (seed content)](content/templates/) and [audit types](content/audit-profiles.yaml)

## Getting started

Prerequisites: Node.js 22+, `pnpm`, and Docker Compose.

```bash
cp .env.example .env
docker compose up -d
pnpm install
pnpm dev
```

Local endpoints:

- **Web app:** http://localhost:3000
- **S3 console (Silo):** http://localhost:9001
- **Mailpit inbox:** http://localhost:8025

## Deployment

Two supported paths, a single VPS with Docker Compose or Vercel with managed services, plus backups and a live security-headers check: see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

### Deployment notes

- Configure `TRUSTED_PROXY_HOPS` to match the number of trusted reverse proxies appending to `X-Forwarded-For` in front of the app (`0` only when exposed directly without a proxy). Without a properly configured `TRUSTED_PROXY_HOPS`, client IP extraction falls back to `"unknown"` and every unauthenticated `/api/v1/share/*` visitor shares the single `"unknown"` rate-limit bucket.
