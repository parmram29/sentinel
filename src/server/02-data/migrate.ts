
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


export async function migrate(): Promise<MigrationOutcome[]> {
  await ensureRevisionTable();

  const applied = new Map<string, string>();
  const rows = await db().query<{ version: string; checksum: string }>(
    "SELECT version, checksum FROM schema_revision",
  );
  for (const row of rows.rows) applied.set(row.version, row.checksum);

  
  
  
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


export async function appliedRevisions(): Promise<string[]> {
  await ensureRevisionTable();
  const rows = await db().query<{ version: string }>(
    "SELECT version FROM schema_revision ORDER BY version",
  );
  return rows.rows.map((r) => r.version);
}


