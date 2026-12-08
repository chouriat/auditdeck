# AuditDeck

A web app (mobile app later) that security auditors use to run checklist-based audits of websites, APIs and mobile apps.

- [Product spec](docs/SPEC.md)
- [Implementation plan](docs/PLAN.md)
- [Handoff: build and review process](docs/HANDOFF.md)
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
