#!/usr/bin/env sh
set -eu

export DATABASE_URL="$DATABASE_URL"
export SESSION_SECRET="$SESSION_SECRET"

exec node server.js
