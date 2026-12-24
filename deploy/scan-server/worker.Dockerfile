# syntax=docker/dockerfile:1
# The scan server's program (apps/scan-worker). It holds no customer data and no database keys.
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS build
WORKDIR /app
COPY . .
RUN npm install -g "pnpm@$(node -p "require('./package.json').packageManager.split('@')[1]")" \
 && pnpm install --frozen-lockfile --filter '@auditdeck/scan-worker...' \
 && pnpm --filter '@auditdeck/scan-worker...' run build \
 && pnpm --filter @auditdeck/scan-worker deploy --prod --legacy /out

FROM docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker-cli

FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
ENV NODE_ENV=production
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=build /out /app
WORKDIR /app
CMD ["node", "dist/main.js"]
