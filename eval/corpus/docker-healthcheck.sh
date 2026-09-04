#!/usr/bin/env sh
# Liveness only. Touches no database and carries no credential.
set -eu

STATUS=$(wget -qO- "http://127.0.0.1:${PORT:-3000}/health?probe=live" || echo "down")

case "$STATUS" in
  *ok*) exit 0 ;;
  *)    exit 1 ;;
esac
