#!/bin/sh
# Backups of the dmarc database into /backups.
#
#   backup.sh                 daily pg_dump at BACKUP_HOUR_UTC, keeping BACKUP_KEEP_DAYS days (default)
#   backup.sh now             one backup now; prints the file name, exit code 1 if it failed
#   backup.sh verify FILE     check that FILE is a complete, readable dump (exit code 1 if not)
#   backup.sh restore FILE    restore FILE over the current database (used by `signet` on rollback)
set -eu
: "${BACKUP_HOUR_UTC:=2}"
: "${BACKUP_KEEP_DAYS:=14}"
: "${BACKUP_MIN_BYTES:=1024}"
: "${BACKUP_DIR:=/backups}"
export PGPASSWORD="${POSTGRES_PASSWORD:-}"
HOST="${PGHOST:-db}"
DB="${PGDATABASE:-dmarc}"

log() { echo "$(date -u) $*"; }

# A dump counts as good when it is big enough and pg_restore can read its table of contents.
verify() {
  f="$1"
  case "$f" in /*) ;; *) f="$BACKUP_DIR/$f" ;; esac
  if [ ! -f "$f" ]; then log "VERIFY FAILED: $f does not exist" >&2; return 1; fi
  size=$(wc -c < "$f" | tr -d ' ')
  if [ "$size" -lt "$BACKUP_MIN_BYTES" ]; then log "VERIFY FAILED: $f is only $size bytes" >&2; return 1; fi
  if ! pg_restore --list "$f" > /dev/null; then log "VERIFY FAILED: pg_restore cannot read $f" >&2; return 1; fi
  if ! pg_restore --list "$f" | grep -q "alembic_version"; then
    log "VERIFY FAILED: $f has no alembic_version table" >&2; return 1
  fi
  log "verified: $(basename "$f") ($size bytes)"
}

backup() {
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  tmp="$BACKUP_DIR/.dmarc-$ts.dump.partial"
  out="$BACKUP_DIR/dmarc-$ts${BACKUP_SUFFIX:-}.dump"
  if pg_dump -h "$HOST" -U dmarc -d "$DB" -Fc -f "$tmp"; then
    mv "$tmp" "$out"
    log "backup written: $(basename "$out")"
    find "$BACKUP_DIR" -name 'dmarc-*.dump' -mtime +"$BACKUP_KEEP_DAYS" -print -delete
    LAST_BACKUP="$out"
    return 0
  fi
  rm -f "$tmp"
  log "BACKUP FAILED" >&2
  return 1
}

restore() {
  f="$1"
  case "$f" in /*) ;; *) f="$BACKUP_DIR/$f" ;; esac
  verify "$f" || return 1
  # Start from an empty schema, so tables a newer migration added are removed as well.
  PGOPTIONS="-c client_min_messages=warning" psql -h "$HOST" -U dmarc -d "$DB" -v ON_ERROR_STOP=1 -q \
    -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION dmarc;"
  pg_restore -h "$HOST" -U dmarc -d "$DB" --no-owner --exit-on-error "$f"
  log "restored: $(basename "$f")"
}

case "${1:-}" in
  now)
    backup || exit 1
    verify "$LAST_BACKUP" || exit 1
    echo "BACKUP_FILE=$(basename "$LAST_BACKUP")"
    exit 0 ;;
  verify)
    [ -n "${2:-}" ] || { echo "usage: backup.sh verify FILE" >&2; exit 2; }
    verify "$2" || exit 1
    exit 0 ;;
  restore)
    [ -n "${2:-}" ] || { echo "usage: backup.sh restore FILE" >&2; exit 2; }
    restore "$2" || exit 1
    exit 0 ;;
  "") ;;
  *) echo "unknown command: $1" >&2; exit 2 ;;
esac

last=""
while true; do
  today=$(date -u +%Y-%m-%d)
  hour=$(date -u +%H)
  if [ "$last" != "$today" ] && [ "${hour#0}" -ge "$BACKUP_HOUR_UTC" ] 2>/dev/null; then
    backup && last="$today" || true
  fi
  sleep 300
done
