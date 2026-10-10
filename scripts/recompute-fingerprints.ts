/**
 * ===========================================================================
 *  RECOMPUTE FINGERPRINTS - re-derive weakness_identity.fingerprint after the
 *  separator fix in src/server/02-data/fingerprint.ts
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    fingerprintOf() joined its hash material on a literal NUL byte instead
 *    of a space, invisibly, since the file's first commit - see the comment
 *    above fingerprintOf() for the full story. Every fingerprint ever
 *    stored used that separator. Fixing it moves every one of them at
 *    once: this script re-derives the correct value for each existing
 *    weakness_identity row and updates it in place, so a triage decision
 *    (false_positive, accepted, ...) stays attached to the row it was made
 *    on instead of going stale - looking "new" - the next time that exact
 *    code is audited again.
 *
 *  HOW A FINGERPRINT IS RE-DERIVED FROM WHAT IS ALREADY STORED
 *    category and source_label live on weakness_identity itself.
 *    offending_code/summary do not - they live on the individual sightings
 *    in weakness. Any ONE linked sighting works: upsertIdentity() only
 *    merges a new sighting into an existing identity when that sighting's
 *    OWN fingerprint, computed under the OLD separator, already matched
 *    the stored one - so every sighting ever linked to a given
 *    weakness_identity_id was already proven to normalise identically for
 *    identity purposes. This picks the most recent, the same LATERAL
 *    pattern the triage_queue view (180) already uses.
 *
 *    An identity with no linked sighting at all (summary is NOT NULL on
 *    every real weakness row, so a NULL summary here means the LATERAL
 *    join found nothing) has nothing to recompute from and is reported,
 *    not guessed at - see the "orphaned" count below.
 *
 *  SAFE TO RUN MORE THAN ONCE
 *    Re-deriving an already-correct fingerprint produces the same value,
 *    so running this again after it has already succeeded changes nothing
 *    the second time - the "changed" count drops to zero.
 *
 *  WHY ONE UPDATE PER ROW, NOT ONE BULK STATEMENT
 *    fingerprintOf()'s normalisation (whitespace collapsing, path
 *    shortening) is real logic, not something worth reimplementing in SQL
 *    where it would inevitably drift from the TypeScript version this
 *    script exists to match exactly. The row count here is small enough
 *    that one UPDATE per row costs nothing that matters.
 *
 *  USAGE
 *      npm run recompute-fingerprints             dry run, prints what would change
 *      npm run recompute-fingerprints -- --write   applies the updates
 *
 *  EDIT THIS FILE WHEN
 *    never, ideally - it exists to undo one specific, now-fixed bug. If
 *    fingerprintOf()'s material formula changes again for a real reason in
 *    the future, write a new, purpose-built script rather than reusing or
 *    renaming this one; conflating two different recomputes in one file
 *    makes it unclear which rows were migrated for which reason.
 */
import "dotenv/config";
import { fingerprintOf } from "../src/server/02-data/fingerprint.js";
import { query, transaction, closeDatabase, hasDatabase } from "../src/server/02-data/pool.js";

const WRITE = process.argv.includes("--write");

interface Row {
  weakness_identity_id: string;
  fingerprint: Buffer;
  category: string;
  source_label: string | null;
  offending_code: string | null;
  summary: string | null;
}

async function main() {
  if (!hasDatabase()) {
    console.error(
      "\n  DATABASE_URL is not set.\n\n" +
        "  Add it to .env, for example:\n" +
        "    DATABASE_URL=postgres://sentinel@localhost:5432/sentinel_dev\n",
    );
    process.exit(1);
  }

  const rows = await query<Row>(
    `SELECT wi.weakness_identity_id, wi.fingerprint, wi.category, wi.source_label,
            w.offending_code, w.summary
       FROM weakness_identity wi
       LEFT JOIN LATERAL (
            SELECT offending_code, summary
              FROM weakness
             WHERE weakness.weakness_identity_id = wi.weakness_identity_id
             ORDER BY weakness_id DESC
             LIMIT 1
       ) w ON true`,
  );

  let changed = 0;
  let unchanged = 0;
  let orphaned = 0;
  const collisions: Array<{ a: string; b: string; fingerprint: string }> = [];
  const seen = new Map<string, string>(); // new fingerprint hex -> weakness_identity_id

  const updates: Array<{ id: string; fingerprint: Buffer }> = [];

  for (const row of rows) {
    if (row.summary === null) {
      orphaned++;
      console.warn(
        `  SKIP  weakness_identity_id=${row.weakness_identity_id} has no linked sighting - nothing to recompute from`,
      );
      continue;
    }

    const recomputed = fingerprintOf({
      category: row.category,
      sourceLabel: row.source_label,
      offendingCode: row.offending_code,
      summary: row.summary,
    });

    const hex = recomputed.toString("hex");
    const existing = seen.get(hex);
    if (existing !== undefined) {
      collisions.push({ a: existing, b: row.weakness_identity_id, fingerprint: hex });
    } else {
      seen.set(hex, row.weakness_identity_id);
    }

    if (recomputed.equals(row.fingerprint)) {
      unchanged++;
      continue;
    }

    changed++;
    updates.push({ id: row.weakness_identity_id, fingerprint: recomputed });
  }

  console.log(`\n  identities examined  ${rows.length}`);
  console.log(`  already correct      ${unchanged}`);
  console.log(`  would change          ${changed}`);
  console.log(`  orphaned (skipped)    ${orphaned}`);

  if (collisions.length > 0) {
    console.log(
      `\n  WARNING: ${collisions.length} pair(s) of DIFFERENT identities would land on the ` +
        `SAME new fingerprint. Resolve these by hand before writing - merging them\n` +
        `  automatically could silently combine two distinct findings' triage history:`,
    );
    for (const c of collisions)
      console.log(`    ${c.a}  <->  ${c.b}   (${c.fingerprint.slice(0, 16)}...)`);
    if (WRITE) {
      console.error("\n  Refusing to write while collisions are unresolved.\n");
      process.exitCode = 1;
      return;
    }
  }

  if (!WRITE) {
    console.log("\n  Dry run only - nothing written. Re-run with --write to apply.\n");
    return;
  }

  await transaction(async (client) => {
    for (const u of updates) {
      await client.query(
        "UPDATE weakness_identity SET fingerprint = $1 WHERE weakness_identity_id = $2",
        [u.fingerprint, u.id],
      );
    }
  });

  console.log(`\n  Updated ${updates.length} row(s).\n`);
}

main()
  .catch((err) => {
    console.error(`\n  ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  })
  .finally(closeDatabase);
