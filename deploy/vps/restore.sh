#!/usr/bin/env bash
# Restores a database dump and the evidence mirror into the running stack.
#   ./restore.sh /var/backups/auditdeck/db/auditdeck-20270101T021500Z.dump
# This REPLACES the current data. Stop traffic first: docker compose stop web pdf-worker
set -euo pipefail

cd "$(dirname "$0")"
set -a
# shellcheck disable=SC1091
. ./.env
set +a

DUMP="${1:?usage: restore.sh <dump file>}"
EVIDENCE_DIR="${BACKUP_DIR:?set BACKUP_DIR}/evidence"
MC_IMAGE="pgsty/silo:RELEASE.2026-12-07T07-00-00Z"

if [ -f "${DUMP}.sha256" ]; then
  sha256sum --check "${DUMP}.sha256"
fi

read -r -p "This replaces the AuditDeck database and evidence with ${DUMP}. Type RESTORE to continue: " answer
[ "${answer}" = "RESTORE" ] || { echo "Aborted."; exit 1; }

docker compose stop web pdf-worker
docker compose exec -T postgres \
  pg_restore --clean --if-exists --no-owner --single-transaction \
  -U "${POSTGRES_USER}" -d "${POSTGRES_DB:-auditdeck}" < "${DUMP}"

docker run --rm --network auditdeck-prod_default \
  -e MC_HOST_local="http://${S3_ACCESS_KEY_ID}:${S3_SECRET_ACCESS_KEY}@minio:9000" \
  -v "${EVIDENCE_DIR}:/backup:ro" \
  "${MC_IMAGE}" mc mirror --quiet --overwrite /backup "local/${S3_BUCKET:-evidence}"

docker compose up -d
echo "Restore finished. Sign in and open a published report to check it."
