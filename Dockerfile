# syntax=docker/dockerfile:1
# AuditDeck image, used by both deployment paths (docs/DEPLOYMENT.md):
# - VPS: the `web`, `pdf-worker` and `migrate` services of deploy/vps/docker-compose.yml
# - Vercel: the PDF worker only (Vercel runs the web tier itself)
#
# The official Playwright image ships Node.js, Chromium and its system libraries. Its tag must
# match the playwright-core version in pnpm-lock.yaml (tests/infra/deployment.test.ts checks it).
FROM mcr.microsoft.com/playwright:v1.65.2-noble AS base
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /app

FROM base AS build
COPY . .
# The Expo app (apps/mobile) is built with EAS, never in this image: skip its dependencies.
# Same pnpm version as package.json "packageManager".
RUN npm install -g "pnpm@$(node -p "require('./package.json').packageManager.split('@')[1]")" \
 && pnpm install --frozen-lockfile --filter '!@auditdeck/mobile'
# Workspace packages first (topological order), then the Next.js app.
RUN pnpm --filter "./packages/*" -r run build && pnpm --filter @auditdeck/web run build

FROM base AS runtime
ENV NODE_ENV=production
# The runtime needs no package manager: services call node_modules/.bin directly.
COPY --from=build --chown=pwuser:pwuser /app /app
USER pwuser
EXPOSE 3000
WORKDIR /app/apps/web
CMD ["node_modules/.bin/next", "start", "-H", "0.0.0.0", "-p", "3000"]
