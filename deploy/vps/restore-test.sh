#!/usr/bin/env bash
# Monthly restore drill (checklist area 9): restores the newest dump into a throwaway
# PostgreSQL container, without touching production, and prints row counts to compare.
set -euo pipefail

cd "$(dirname "$0")"
set -a
# shellcheck disable=SC1091
. ./.env
set +a

DUMP="${1:-$(ls -1t "${BACKUP_DIR:?set BACKUP_DIR}"/db/auditdeck-*.dump | head -n 1)}"
NAME="auditdeck-restore-test-$$"
COUNTS_SQL='SELECT (SELECT count(*) FROM "Organization") AS orgs, (SELECT count(*) FROM "Audit") AS audits, (SELECT count(*) FROM "Finding") AS findings, (SELECT count(*) FROM "Evidence") AS evidence, (SELECT count(*) FROM "ReportSnapshot") AS reports;'

echo "Restore drill with ${DUMP}"
[ -f "${DUMP}.sha256" ] && sha256sum --check "${DUMP}.sha256"

docker run -d --rm --name "${NAME}" -e POSTGRES_PASSWORD=restore-test -e POSTGRES_DB=restore postgres:16-alpine > /dev/null
trap 'docker rm -f "${NAME}" > /dev/null 2>&1 || true' EXIT
until docker exec "${NAME}" pg_isready -U postgres -d restore > /dev/null 2>&1; do sleep 1; done
sleep 2

docker exec -i "${NAME}" pg_restore --no-owner --exit-on-error -U postgres -d restore < "${DUMP}"

echo "Restored copy:"
docker exec "${NAME}" psql -U postgres -d restore -c "${COUNTS_SQL}"
echo "Production now (counts may have grown since the dump):"
docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB:-auditdeck}" -c "${COUNTS_SQL}"

MISSING=0
while IFS= read -r key; do
  [ -z "${key}" ] && continue
  if [ ! -e "${BACKUP_DIR}/evidence/${key}" ]; then
    echo "Evidence object missing from the mirror: ${key}"
    MISSING=$((MISSING + 1))
  fi
done < <(docker exec "${NAME}" psql -U postgres -d restore -At -c 'SELECT "storageKey" FROM "Evidence"')
echo "Evidence objects referenced by the dump but missing from the mirror: ${MISSING}"
[ "${MISSING}" -eq 0 ] || exit 1
echo "Restore drill passed."
