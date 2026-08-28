#!/usr/bin/env bash
# ===========================================================================
#  BUDGET RACE - proof that the cap in 110 actually holds
# ===========================================================================
#
#  WHAT THIS PROVES
#    Twenty clients try to claim $0.10 each, simultaneously, against a
#    ceiling of $1.00. A correct budget admits exactly ten of them.
#
#  WHY IT RUNS BOTH VERSIONS
#    A test that only shows the fix passing proves nothing about whether the
#    bug was ever real. This runs the naive read-then-write first, so the
#    overspend is visible, and then the single-statement version.
#
#  USAGE
#    PGHOST=/tmp PGPORT=5433 PGUSER=sentinel PGDATABASE=sentinel_dev \
#      ./db/verify/budget-race.sh
set -uo pipefail

CLIENTS=${CLIENTS:-20}
CLAIM=0.10
CEILING=1.00

q () { psql -t -A -q -c "$1" 2>/dev/null; }

reset () {
  q "DELETE FROM spend_window WHERE period_label = '$1';" >/dev/null
  q "INSERT INTO spend_window (scope, period_label, ceiling_usd)
     VALUES ('service_monthly', '$1', $CEILING);" >/dev/null
}

report () {
  local label=$1 expected=$2
  local held; held=$(q "SELECT held_usd FROM spend_window WHERE period_label = '$label';")
  local over; over=$(q "SELECT held_usd > ceiling_usd FROM spend_window WHERE period_label = '$label';")
  printf '  ceiling %-6s held %-10s over budget: %s\n' "$CEILING" "$held" "$over"
  if [ "$over" = "t" ]; then echo "  RESULT: cap broken"; else echo "  RESULT: cap held"; fi
  [ "$over" = "$expected" ]
}

# --- the bug: check and act as two separate statements ---------------------
echo "NAIVE (read, decide, then write - what budget.ts does today)"
reset NAIVE
for _ in $(seq 1 "$CLIENTS"); do
  (
    room=$(q "SELECT (held_usd + charged_usd + $CLAIM <= ceiling_usd)
                FROM spend_window WHERE period_label = 'NAIVE';")
    sleep 0.05                                   # the gap every real request has
    [ "$room" = "t" ] && q "UPDATE spend_window
                               SET held_usd = held_usd + $CLAIM
                             WHERE period_label = 'NAIVE';" >/dev/null
  ) &
done
wait 2>/dev/null
report NAIVE t; naive_broke=$?

# --- the fix: one statement, so there is no gap ----------------------------
echo
echo "GUARDED (the WHERE clause decides - migration 110)"
reset GUARDED
admitted=$(mktemp)
for _ in $(seq 1 "$CLIENTS"); do
  (
    r=$(q "UPDATE spend_window
              SET held_usd = held_usd + $CLAIM
            WHERE scope = 'service_monthly'
              AND period_label = 'GUARDED'
              AND held_usd + charged_usd + $CLAIM <= ceiling_usd
          RETURNING spend_window_id;")
    [ -n "$r" ] && echo x >> "$admitted"
  ) &
done
wait 2>/dev/null
echo "  admitted $(wc -l < "$admitted" | tr -d ' ') of $CLIENTS  (expected 10)"
report GUARDED f; guarded_held=$?
rm -f "$admitted"

echo
if [ $naive_broke -eq 0 ] && [ $guarded_held -eq 0 ]; then
  echo "PASS - the race is real, and the single-statement version closes it."
  exit 0
fi
echo "FAIL - one of the two did not behave as expected."
exit 1
