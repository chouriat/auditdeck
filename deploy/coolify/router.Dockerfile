# Caddy with the router config baked in, so Coolify needs no bind mount from the repository.
FROM caddy:2.10.2-alpine
COPY deploy/coolify/Caddyfile /etc/caddy/Caddyfile
