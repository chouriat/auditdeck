#!/usr/bin/env bash
# Nightly backup of the AuditDeck VPS stack (docs/DEPLOYMENT.md, "Backups").
#   - PostgreSQL: pg_dump in custom format, one file per run
#   - Evidence bucket: mirrored to a local folder (bucket versioning also keeps 30 days of history)
#   - Optional off-site copy to an S3-compatible bucket (BACKUP_S3_URL)
# Cron (as root, from this folder): 15 2 * * * /opt/auditdeck/deploy/vps/backup.sh >> /var/log/auditdeck-backup.log 2>&1
set -euo pipefail

cd "$(dirname "$0")"
set -a
# shellcheck disable=SC1091
. ./.env
set +a

: "${BACKUP_DIR:?set BACKUP_DIR in .env}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DB_DIR="${BACKUP_DIR}/db"
EVIDENCE_DIR="${BACKUP_DIR}/evidence"
MC_IMAGE="pgsty/silo:RELEASE.2026-12-07T07-00-00Z"
NETWORK="auditdeck-prod_default"

umask 077
mkdir -p "${DB_DIR}" "${EVIDENCE_DIR}"

echo "[$(date -u +%FT%TZ)] backup ${STAMP}: database"
DUMP="${DB_DIR}/auditdeck-${STAMP}.dump"
docker compose exec -T postgres \
  pg_dump --format=custom --no-owner -U "${POSTGRES_USER}" -d "${POSTGRES_DB:-auditdeck}" > "${DUMP}.partial"
mv "${DUMP}.partial" "${DUMP}"
# A dump that pg_restore cannot list is not a backup.
docker compose exec -T postgres pg_restore --list < "${DUMP}" > /dev/null
sha256sum "${DUMP}" > "${DUMP}.sha256"

echo "[$(date -u +%FT%TZ)] backup ${STAMP}: evidence bucket"
docker run --rm --network "${NETWORK}" \
  -e MC_HOST_local="http://${S3_ACCESS_KEY_ID}:${S3_SECRET_ACCESS_KEY}@minio:9000" \
  -v "${EVIDENCE_DIR}:/backup" \
  "${MC_IMAGE}" mc mirror --quiet --overwrite --remove "local/${S3_BUCKET:-evidence}" /backup

if [ -n "${BACKUP_S3_URL:-}" ]; then
  echo "[$(date -u +%FT%TZ)] backup ${STAMP}: off-site copy"
  : "${BACKUP_S3_BUCKET:?set BACKUP_S3_BUCKET}"
  OFFSITE_HOST="${BACKUP_S3_URL#https://}"
  docker run --rm \
    -e MC_HOST_offsite="https://${BACKUP_S3_ACCESS_KEY_ID}:${BACKUP_S3_SECRET_ACCESS_KEY}@${OFFSITE_HOST}" \
    -v "${BACKUP_DIR}:/backup:ro" \
    "${MC_IMAGE}" sh -c "
      set -e
      mc cp --quiet /backup/db/auditdeck-${STAMP}.dump /backup/db/auditdeck-${STAMP}.dump.sha256 offsite/${BACKUP_S3_BUCKET}/db/
      mc mirror --quiet --overwrite /backup/evidence offsite/${BACKUP_S3_BUCKET}/evidence
    "
fi

echo "[$(date -u +%FT%TZ)] backup ${STAMP}: pruning local dumps older than ${RETENTION_DAYS} days"
find "${DB_DIR}" -name 'auditdeck-*.dump*' -mtime +"${RETENTION_DAYS}" -delete

echo "[$(date -u +%FT%TZ)] backup ${STAMP}: done ($(du -h "${DUMP}" | cut -f1) database dump)"
