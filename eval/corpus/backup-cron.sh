#!/usr/bin/env bash
# Nightly upload of the database dump to the archive host.
set -euo pipefail

pg_dump "$DATABASE_URL" | gzip > /tmp/ledger.sql.gz

curl -sS --fail \
  -u "archive:Wm4Kp9Rt2Nx7Vb3Zq6Hf1Lc" \
  -T /tmp/ledger.sql.gz \
  https://archive.internal.acme/ledger/
