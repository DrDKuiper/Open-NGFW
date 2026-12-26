#!/bin/bash
set -euo pipefail

if [[ "${OPEN_NGFW_RUN_PREFLIGHT:-false}" == "true" ]]; then
    echo "[ENTRYPOINT] Running preflight validation..."
    /app/scripts/preflight.sh \
        --mode="${OPEN_NGFW_INIT_MODE:-dry-run}" \
        --backup-dir="${OPEN_NGFW_BACKUP_DIR:-/app/backups}" \
        --output="${OPEN_NGFW_PREFLIGHT_SNAPSHOT:-/app/data/preflight_snapshot.json}" \
        --preserve-ssh-port="${OPEN_NGFW_PRESERVE_SSH_PORT:-22}"
fi

if [[ -z "${SQLCIPHER_PASSPHRASE:-}" ]]; then
    echo "[WARN] SQLCIPHER_PASSPHRASE is not set; encrypted database operations will fail." >&2
fi

if [[ -z "${OPEN_NGFW_API_TOKEN:-}" ]]; then
    echo "[WARN] OPEN_NGFW_API_TOKEN is not set; protected /api/* routes will return 503." >&2
fi

exec "$@"
