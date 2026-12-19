#!/usr/bin/env bash
# Nightly backup of AuditDeck deployed with Coolify (docs/DEPLOYMENT.md, "Variant: Coolify").
#   - PostgreSQL: pg_dump in custom format, verified with pg_restore --list, SHA-256 next to it
#   - Evidence bucket: mirrored to a local folder (bucket versioning also keeps 30 days of history)
#   - Off-site copy to an S3-compatible bucket when BACKUP_S3_URL is set
#
# Settings come from the app's Coolify environment (/data/coolify/applications/<uuid>/.env), so the
# off-site keys are entered in Coolify like every other secret:
#   BACKUP_S3_URL (e.g. https://<account>.r2.cloudflarestorage.com), BACKUP_S3_BUCKET (default
#   auditdeck-backups),
#   BACKUP_S3_ACCESS_KEY_ID, BACKUP_S3_SECRET_ACCESS_KEY, optional BACKUP_RETENTION_DAYS (14).
#
# Usage (as root): backup.sh <coolify-app-uuid>
# Cron: 15 2 * * * root /usr/local/sbin/auditdeck-backup.sh <uuid> >> /var/log/auditdeck-backup.log 2>&1
set -euo pipefail

APP_UUID="${1:?usage: backup.sh <coolify-app-uuid>}"
ENV_FILE="/data/coolify/applications/${APP_UUID}/.env"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/auditdeck}"
MC_IMAGE="pgsty/silo:RELEASE.2026-12-07T07-00-00Z"

# Read KEY=value lines without executing the file.
env_value() {
  sed -n "s/^$1=//p" "${ENV_FILE}" | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

# Coolify names containers <service>-<uuid>-<timestamp>; pick the running one.
container() {
  docker ps --filter "name=^$1-${APP_UUID}-" --format '{{.Names}}' | head -n 1
}

POSTGRES_USER="$(env_value POSTGRES_USER)"
POSTGRES_DB="$(env_value POSTGRES_DB)"
S3_BUCKET="$(env_value S3_BUCKET)"
S3_ACCESS_KEY_ID="$(env_value S3_ACCESS_KEY_ID)"
S3_SECRET_ACCESS_KEY="$(env_value S3_SECRET_ACCESS_KEY)"
BACKUP_S3_URL="$(env_value BACKUP_S3_URL)"
RETENTION_DAYS="$(env_value BACKUP_RETENTION_DAYS)"
RETENTION_DAYS="${RETENTION_DAYS:-14}"

PG="$(container postgres)"
MINIO="$(container minio)"
if [ -z "${PG}" ] || [ -z "${MINIO}" ]; then
  echo "postgres or minio container for ${APP_UUID} is not running" >&2
  exit 1
fi
NETWORK="$(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' "${MINIO}" | grep -vx coolify | head -n 1)"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DB_DIR="${BACKUP_DIR}/db"
EVIDENCE_DIR="${BACKUP_DIR}/evidence"
umask 077
mkdir -p "${DB_DIR}" "${EVIDENCE_DIR}"

echo "[$(date -u +%FT%TZ)] backup ${STAMP}: database"
DUMP="${DB_DIR}/auditdeck-${STAMP}.dump"
docker exec "${PG}" pg_dump --format=custom --no-owner -U "${POSTGRES_USER:-auditdeck}" -d "${POSTGRES_DB:-auditdeck}" > "${DUMP}.partial"
mv "${DUMP}.partial" "${DUMP}"
# A dump that pg_restore cannot list is not a backup.
docker exec -i "${PG}" pg_restore --list < "${DUMP}" > /dev/null
(cd "${DB_DIR}" && sha256sum "$(basename "${DUMP}")" > "$(basename "${DUMP}").sha256")

echo "[$(date -u +%FT%TZ)] backup ${STAMP}: evidence bucket"
docker run --rm --network "${NETWORK}" \
  -e MC_HOST_local="http://${S3_ACCESS_KEY_ID}:${S3_SECRET_ACCESS_KEY}@minio:9000" \
  -v "${EVIDENCE_DIR}:/backup" \
  "${MC_IMAGE}" mc mirror --quiet --overwrite --remove "local/${S3_BUCKET:-evidence}" /backup

if [ -n "${BACKUP_S3_URL}" ]; then
  echo "[$(date -u +%FT%TZ)] backup ${STAMP}: off-site copy"
  BACKUP_S3_BUCKET="$(env_value BACKUP_S3_BUCKET)"
  BACKUP_S3_BUCKET="${BACKUP_S3_BUCKET:-auditdeck-backups}"
  docker run --rm \
    -e MC_HOST_offsite="https://$(env_value BACKUP_S3_ACCESS_KEY_ID):$(env_value BACKUP_S3_SECRET_ACCESS_KEY)@${BACKUP_S3_URL#https://}" \
    -v "${BACKUP_DIR}:/backup:ro" \
    "${MC_IMAGE}" sh -c "
      set -e
      mc cp --quiet /backup/db/auditdeck-${STAMP}.dump /backup/db/auditdeck-${STAMP}.dump.sha256 offsite/${BACKUP_S3_BUCKET}/db/
      mc mirror --quiet --overwrite /backup/evidence offsite/${BACKUP_S3_BUCKET}/evidence
    "
else
  echo "[$(date -u +%FT%TZ)] backup ${STAMP}: WARNING no off-site copy (BACKUP_S3_URL is not set)"
fi

echo "[$(date -u +%FT%TZ)] backup ${STAMP}: pruning local dumps older than ${RETENTION_DAYS} days"
find "${DB_DIR}" -name 'auditdeck-*.dump*' -mtime +"${RETENTION_DAYS}" -delete

echo "[$(date -u +%FT%TZ)] backup ${STAMP}: done ($(du -h "${DUMP}" | cut -f1) database dump)"
