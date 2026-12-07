#!/usr/bin/env bash
#
# gpmon-backup.sh — backup/snapshot di QUESTO host verso Dropbox (rclone + restic).
#
# Ogni server fa il backup di sé stesso: restic gira in locale e scrive nel repo
# cifrato su Dropbox tramite il backend rclone. Il collector GPMonitor fa solo da grilletto
# via il canale azioni forced-command (gpmon-action.py -> qui, in background).
#
# Uso:   gpmon-backup.sh <backup|snapshot>
#
#   backup   = dati granulari (dump DB + volumi Docker + config), per-host
#   snapshot = immagine completa della root "/" (con esclusioni di sistema)
#
# Config attesa sull'host (provisioning una-tantum):
#   /root/.config/rclone/rclone.conf     remote "dropbox" (es. app-folder dedicata)
#   /etc/gpmon-backup/restic-pass         password del repo restic (chmod 600)
#   /etc/gpmon-backup/profile.sh          profilo di backup dell'host (vedi gpmon-backup.profile.example.sh):
#                                         definisce PATHS/EXCL ed eventuali dump in "$STAGE/dumps"
#
# Repo (uno per host):  rclone:dropbox:repos/<hostname>
#
set -uo pipefail

MODE="${1:-backup}"
export RCLONE_CONFIG="${RCLONE_CONFIG:-/root/.config/rclone/rclone.conf}"
export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/gpmon-backup/restic-pass}"

HOST="$(hostname -s)"
REPO="rclone:dropbox:repos/${HOST}"
LOG=/var/log/gpmon-backup.log

log(){ echo "[$(date '+%F %T')] [$MODE] $*" | tee -a "$LOG" >&2; }

# --- prerequisiti ---
command -v restic >/dev/null || { log "ERRORE: restic assente"; exit 1; }
command -v rclone >/dev/null || { log "ERRORE: rclone assente"; exit 1; }
[ -r "$RESTIC_PASSWORD_FILE" ] || { log "ERRORE: password file $RESTIC_PASSWORD_FILE assente"; exit 1; }

# --- comandi di GESTIONE (sincroni, niente staging/init) --------------------
# Usati dalla dashboard per lo storico e la manutenzione dei backup.
case "$MODE" in
  list)
    # elenco snapshot del repo in JSON compatto: [{id,time,kind,host,paths}]
    # NB: python3 -c (NON heredoc) così stdin resta il pipe di restic.
    restic -r "$REPO" snapshots --json 2>/dev/null | python3 -c '
import sys, json, subprocess
host, repo = sys.argv[1], sys.argv[2]
try:
    data = json.load(sys.stdin)
except Exception:
    data = []
out = []
for s in data if isinstance(data, list) else []:
    tags = s.get("tags") or []
    kind = "snapshot" if "snapshot" in tags else ("backup" if "backup" in tags else (tags[0] if tags else "?"))
    sid = s.get("id") or ""
    size = None
    if sid:
        try:
            r = subprocess.run(["restic", "-r", repo, "stats", "--mode", "restore-size", "--json", sid],
                               capture_output=True, text=True, timeout=120)
            if r.returncode == 0 and r.stdout.strip():
                size = json.loads(r.stdout).get("total_size")
        except Exception:
            size = None
    out.append({"id": s.get("short_id") or sid[:8],
                "time": s.get("time", ""),
                "kind": kind,
                "host": host,
                "size": size,
                "paths": s.get("paths") or []})
out.sort(key=lambda x: x["time"], reverse=True)
print(json.dumps(out))
' "$HOST" "$REPO"
    exit 0;;
  forget)
    ID="${2:-}"
    case "$ID" in ''|*[!0-9a-fA-F]*) echo "ID snapshot non valido" >&2; exit 2;; esac
    log "forget snapshot $ID su $REPO"
    restic -r "$REPO" forget "$ID" --prune 2>&1
    exit $?;;
  cancel)
    # restic è interrompibile: un SIGTERM lascia il repo consistente (lo snapshot
    # parziale non viene creato). Fermiamo backup/snapshot in corso su QUESTO host.
    if pkill -TERM -f "restic -r $REPO backup" 2>/dev/null; then
      echo "interruzione inviata al backup/snapshot in corso"
    else
      echo "nessun backup/snapshot in corso"
    fi
    exit 0;;
esac

# --- init repo al primo giro ---
if ! restic -r "$REPO" cat config >/dev/null 2>&1; then
  log "inizializzo repo $REPO"
  restic -r "$REPO" init >/dev/null 2>>"$LOG" || { log "init FALLITO"; exit 1; }
fi

STAGE="$(mktemp -d /var/tmp/gpmon-bk.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT

rc=1
if [ "$MODE" = "snapshot" ]; then
  # ---- SNAPSHOT: immagine completa della root ----
  log "avvio SNAPSHOT full-/ su $REPO"
  restic -r "$REPO" backup / \
      --tag snapshot --host "$HOST" --exclude-caches \
      --exclude '/proc/*'  --exclude '/sys/*'  --exclude '/dev/*' \
      --exclude '/run/*'   --exclude '/tmp/*'  --exclude '/var/tmp/*' \
      --exclude '/mnt/*'   --exclude '/media/*' --exclude '/lost+found' \
      --exclude '/swapfile' --exclude '/swap.img' \
      --exclude '/var/cache/*' \
      --exclude '/var/lib/docker/overlay2/*' \
      2>&1 | tee -a "$LOG"
  rc=${PIPESTATUS[0]}

elif [ "$MODE" = "backup" ]; then
  # ---- BACKUP granulare: dump DB + volumi + config (per-host) ----
  log "avvio BACKUP granulare su $REPO"
  mkdir -p "$STAGE/dumps"
  declare -a PATHS EXCL
  EXCL=()

  PROFILE=/etc/gpmon-backup/profile.sh
  [ -r "$PROFILE" ] || { log "nessun profilo di backup ($PROFILE) per '$HOST'"; exit 1; }
  # shellcheck source=/dev/null
  . "$PROFILE"
  [ "${#PATHS[@]}" -gt 0 ] || { log "profilo senza PATHS"; exit 1; }

  restic -r "$REPO" backup "${PATHS[@]}" "${EXCL[@]}" --tag backup --host "$HOST" 2>&1 | tee -a "$LOG"
  rc=${PIPESTATUS[0]}

else
  log "modalità sconosciuta: '$MODE' (usa backup|snapshot)"; exit 2
fi

if [ "${rc:-1}" -ne 0 ]; then
  log "restic FALLITO (rc=$rc)"; exit "$rc"
fi

# --- retention (indipendente per tag) ---
restic -r "$REPO" forget --tag "$MODE" \
    --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune \
    >>"$LOG" 2>&1 || log "WARN: retention/prune fallita"

log "OK $MODE completato su $HOST"
exit 0
