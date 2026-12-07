# /etc/gpmon-backup/profile.sh — profilo di backup granulare di QUESTO host (letto da gpmon-backup.sh).
# Definisce PATHS (cartelle da salvare) ed EXCL (opzioni --exclude di restic).
# I dump vanno scritti in "$STAGE/dumps" (aggiungilo a PATHS). Esci con 'exit 1' se un dump fallisce.

# Esempio: Postgres in container + config dello stack + volume Docker
docker exec my-postgres sh -c 'pg_dumpall -U "${POSTGRES_USER:-postgres}"' > "$STAGE/dumps/postgres.sql" \
  || { log "dump postgres FALLITO"; exit 1; }

PATHS=("$STAGE/dumps" /opt/my-stack /var/lib/docker/volumes/my-stack_data/_data)
EXCL=(--exclude '/opt/my-stack/cache')
