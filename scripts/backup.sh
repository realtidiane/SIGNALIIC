#!/bin/sh
# Sauvegarde base + pièces jointes (déjà chiffrées) dans ./backups. Les clés du fichier .env se sauvegardent à part.
set -eu
stamp=$(date -u +%Y%m%dT%H%M%SZ)
umask 077
pg_dump -Fc -f "/backups/$stamp.dump"
tar -C /data/attachments -czf "/backups/$stamp.attachments.tar.gz" .
( cd /backups && sha256sum "$stamp.dump" "$stamp.attachments.tar.gz" > "$stamp.sha256" )
echo "Sauvegarde créée : $stamp"
