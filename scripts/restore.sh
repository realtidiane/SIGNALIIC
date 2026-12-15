#!/bin/sh
# Restauration. Arrêter d'abord backend et worker. Usage : docker compose run --rm restore <horodatage>
set -eu
stamp=${1:?"usage : restore <horodatage>"}
cd /backups
sha256sum -c "$stamp.sha256"
pg_restore --clean --if-exists --exit-on-error --single-transaction -d "$PGDATABASE" "$stamp.dump"
find /data/attachments -mindepth 1 -delete
tar -C /data/attachments -xzf "$stamp.attachments.tar.gz"
chown -R 10001 /data/attachments
echo "Restauration terminée : $stamp"
