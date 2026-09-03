#!/usr/bin/env bash
# ============================================================================
#  SENTINEL - database backup
# ============================================================================
#
#  USAGE
#    ./deploy/backup.sh              write a new dump, prune old ones
#    ./deploy/backup.sh --verify     also prove the newest dump restores
#
#  WHAT IS WORTH BACKING UP AND WHAT IS NOT
#    Everything that matters is in PostgreSQL. The containers are rebuilt from
#    the repository, Caddy's certificates are re-issued on demand, and the
#    built front end is regenerated. The database holds the accounts, the
#    inspections, the findings and - the one that cannot be reconstructed from
#    anywhere - the money ledger.
#
#  WHY --verify EXISTS
#    A backup that has never been restored is not a backup, it is a file. The
#    common failure is not a missing dump, it is a dump that has been silently
#    truncated, or written with a client version that cannot read it back, for
#    months. --verify restores the newest dump into a THROWAWAY database and
#    counts the rows, so the answer to "do the backups work" is something you
#    have observed rather than something you assume.
#
#  SCHEDULE IT
#    crontab -e, then:
#      15 3 * * *  cd /opt/sentinel && ./deploy/backup.sh >> /var/log/sentinel-backup.log 2>&1
#      15 4 * * 0  cd /opt/sentinel && ./deploy/backup.sh --verify >> /var/log/sentinel-backup.log 2>&1
#    Nightly dump, weekly proof.

# -e   stop on the first failure
# -u   an unset variable is an error, not an empty string
# -o pipefail  a failure anywhere in a pipeline fails the pipeline
#
# The third one is the one that matters here: without it `pg_dump | gzip`
# reports success whenever gzip succeeds, which it does even when pg_dump
# failed and sent it nothing. That is how a directory fills with valid,
# empty archives.
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/var/backups/sentinel}"
KEEP_DAYS="${KEEP_DAYS:-14}"
DB_SERVICE="db"
DB_USER="${POSTGRES_USER:-sentinel}"
DB_NAME="${POSTGRES_DB:-sentinel}"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
target="${BACKUP_DIR}/sentinel-${stamp}.sql.gz"

mkdir -p "$BACKUP_DIR"

echo "[backup] dumping ${DB_NAME} -> ${target}"

# Written to a .part file and renamed only on success. A rename within one
# filesystem is atomic, so the directory never contains a half-written file
# that looks finished - which is precisely the file a restore would reach for
# during the incident that interrupted it.
docker compose exec -T "$DB_SERVICE" \
  pg_dump --username="$DB_USER" --dbname="$DB_NAME" --clean --if-exists \
  | gzip -9 > "${target}.part"

mv "${target}.part" "$target"

size="$(du -h "$target" | cut -f1)"
echo "[backup] wrote ${target} (${size})"

# Prune AFTER a successful write, never before. Deleting first would mean a
# failed dump leaves fewer backups than it found.
deleted="$(find "$BACKUP_DIR" -name 'sentinel-*.sql.gz' -mtime "+${KEEP_DAYS}" -print -delete | wc -l)"
echo "[backup] pruned ${deleted} dump(s) older than ${KEEP_DAYS} days"

# ---------------------------------------------------------------------------
# The proof
# ---------------------------------------------------------------------------
if [[ "${1:-}" == "--verify" ]]; then
  scratch="verify_$(date -u +%s)"
  echo "[verify] restoring newest dump into throwaway database ${scratch}"

  # A separate database on the same server, dropped at the end. It never
  # touches the live one - a "verification" that restores over production is
  # not a verification, it is an outage.
  docker compose exec -T "$DB_SERVICE" createdb --username="$DB_USER" "$scratch"

  trap 'docker compose exec -T "$DB_SERVICE" dropdb --username="'"$DB_USER"'" --if-exists "'"$scratch"'" >/dev/null 2>&1 || true' EXIT

  gunzip -c "$target" \
    | docker compose exec -T "$DB_SERVICE" \
        psql --username="$DB_USER" --dbname="$scratch" --quiet --set ON_ERROR_STOP=1 \
    > /dev/null

  echo "[verify] row counts in the restored copy:"
  docker compose exec -T "$DB_SERVICE" \
    psql --username="$DB_USER" --dbname="$scratch" --tuples-only --no-align --command "
      SELECT '  analyst      ' || count(*) FROM analyst
      UNION ALL SELECT '  inspection   ' || count(*) FROM inspection
      UNION ALL SELECT '  weakness     ' || count(*) FROM weakness
      UNION ALL SELECT '  spend_entry  ' || count(*) FROM spend_entry;"

  echo "[verify] restore succeeded"
fi
