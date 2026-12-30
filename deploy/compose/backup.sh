#!/bin/sh
# Dumps the database. Run it every day (cert-herder-backup.timer) and before an upgrade. The master key is not in
# the dump and is kept elsewhere.
set -eu
cd "$(dirname "$0")"
dir=${BACKUP_DIR:-/var/backups/cert-herder}
umask 077
mkdir -p "$dir"
file=$dir/cert-herder-$(date -u +%Y%m%dT%H%M%SZ).dump
docker compose exec -T postgres pg_dump --format=custom -U certherder certherder >"$file.tmp"
# A dump that cannot be read is no backup.
docker compose exec -T postgres pg_restore --list <"$file.tmp" >/dev/null
mv "$file.tmp" "$file"
find "$dir" -name 'cert-herder-*.dump*' -mtime +"${BACKUP_KEEP_DAYS:-30}" -delete
echo "$file"
