#!/bin/sh
# Crée le rôle applicatif (moindre privilège). Exécuté une seule fois, à la création du volume.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v pw="$APP_DB_PASSWORD" <<'SQL'
CREATE ROLE signaliic_app LOGIN PASSWORD :'pw';
SQL
