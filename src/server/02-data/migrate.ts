/**
 * ===========================================================================
 *  2.3  THE MIGRATION RUNNER - applies db/migrations, once each, in order
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Reads db/migrations/*.sql in filename order, skips the ones already
 *    recorded as applied, and runs the rest.
 *
 *  WHY THE BOOKKEEPING TABLE IS CREATED HERE AND NOT BY A MIGRATION
 *    The table that records which migrations have run cannot itself be
 *    recorded by one. It has to exist before the first migration is
 *    considered, so the runner creates it. This is the one piece of schema
 *    that is not in db/migrations, and the reason is unavoidable rather than
 *    stylistic.
 *
 *  WHY EACH MIGRATION RUNS INSIDE A TRANSACTION
 *    PostgreSQL, unlike MySQL and Oracle, can roll back DDL. So a migration
 *    that creates three tables and fails on the third leaves NOTHING behind -
 *    not two tables and a puzzle.
 *
 *    That property is worth more than it sounds. A half-applied migration is
 *    the worst state a database can be in: the runner thinks it did not run,
 *    re-running it fails because half its objects exist, and someone has to
 *    work out by hand which half.
 *
 *    The version row is inserted inside the same transaction as the work, so
 *    "the migration ran" and "the migration is recorded" cannot disagree.
 *
 *  WHY IT REFUSES TO RUN A FILE THAT CHANGED
 *    Each applied migration's checksum is stored. If the file on disk no
 *    longer matches, the runner stops.
 *
 *    Migrations are forward-only: a file that has run anywhere is never
 *    edited. Editing one means the developer who ran the old version and the
 *    developer who ran the new one have different databases, both believe
 *    they are up to date, and nothing will ever tell them otherwise. This
 *    check turns that silent divergence into a loud failure.
 *
 *  EDIT THIS FILE WHEN
 *    - migrations should live somewhere other than db/migrations
 *    - you need a down-migration mechanism (read the note at the bottom first)
 */
import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { db, transaction } from "./pool.js";

const MIGRATION_DIR = "db/migrations";

export interface MigrationOutcome {
  version: string;
  applied: boolean;
  ms: number;
}

/** The runner's own table. Created before anything is considered. */
async function ensureRevisionTable(): Promise<void> {
  await db().query(`
    CREATE TABLE IF NOT EXISTS schema_revision
      ( version     text        NOT NULL
      , checksum    text        NOT NULL
      , applied_at  timestamptz NOT NULL DEFAULT now()
      , CONSTRAINT pk_schema_revision PRIMARY KEY (version)
      )
  `);
}

function checksum(sql: string): string {
  return createHash("sha256").update(sql).digest("hex");
}

/**
 * Apply everything not yet applied.
 *
 * Returns one row per migration file, so a caller can report what happened
 * rather than guessing from the absence of an exception.
 */
export async function migrate(): Promise<MigrationOutcome[]> {
  await ensureRevisionTable();

  const applied = new Map<string, string>();
  const rows = await db().query<{ version: string; checksum: string }>(
    "SELECT version, checksum FROM schema_revision",
  );
  for (const row of rows.rows) applied.set(row.version, row.checksum);

  // Sorted by filename, which is why they are numbered. The numbering encodes
  // foreign key dependency order: a table is created only after everything it
  // references. See db/README.md.
  const files = (await readdir(MIGRATION_DIR))
    .filter((f) => f.endsWith(".sql"))
    .sort();

  const outcomes: MigrationOutcome[] = [];

  for (const file of files) {
    const version = file.replace(/\.sql$/, "");
    const sql = await readFile(join(MIGRATION_DIR, file), "utf8");
    const sum = checksum(sql);
    const previous = applied.get(version);

    if (previous !== undefined) {
      if (previous !== sum) {
        throw new Error(
          `Migration ${version} has changed since it was applied.\n` +
            `  recorded: ${previous.slice(0, 12)}\n` +
            `  on disk:  ${sum.slice(0, 12)}\n\n` +
            `Migrations are forward-only. Restore the file and write a new\n` +
            `migration for the change instead. If this database is a scratch\n` +
            `copy, reset it with db/rebuild.sql.`,
        );
      }
      outcomes.push({ version, applied: false, ms: 0 });
      continue;
    }

    const started = Date.now();
    // The migration and the record of it, in one transaction. Either both
    // happen or neither does.
    await transaction(async (client) => {
      await client.query(sql);
      await client.query(
        "INSERT INTO schema_revision (version, checksum) VALUES ($1, $2)",
        [version, sum],
      );
    });
    outcomes.push({ version, applied: true, ms: Date.now() - started });
  }

  return outcomes;
}

/** Versions applied, in order. For the doctor and the startup banner. */
export async function appliedRevisions(): Promise<string[]> {
  await ensureRevisionTable();
  const rows = await db().query<{ version: string }>(
    "SELECT version FROM schema_revision ORDER BY version",
  );
  return rows.rows.map((r) => r.version);
}

/**
 * ON THE ABSENCE OF DOWN MIGRATIONS
 *
 *   There is no rollback mechanism here, and that is a decision rather than
 *   an omission.
 *
 *   A down migration is only honest when it can restore what was lost. For
 *   CREATE TABLE it can - drop it. For "DROP COLUMN offending_code" it cannot:
 *   the data is gone, and a down migration that recreates the column pretends
 *   otherwise. Teams that write them tend to discover the pretence during the
 *   incident where they finally try to use one.
 *
 *   The honest alternative is what this runner does: go forward. If 090 was
 *   wrong, 140 fixes it, and the fix is a migration like any other - reviewed,
 *   checksummed, and applied in order.
 *
 *   Development is the case where reversing genuinely helps, and db/rebuild.sql
 *   covers it by dropping everything so the sequence can be replayed from
 *   scratch. That is a real reset, not a simulated one.
 */
