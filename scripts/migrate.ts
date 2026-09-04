/**
 * ===========================================================================
 *  npm run migrate - apply pending database migrations
 * ===========================================================================
 *
 *  USAGE
 *    npm run migrate          apply everything not yet applied
 *    npm run migrate -- --dry show what would run, change nothing
 *
 *  WHY A --dry FLAG EXISTS
 *    Because the answer to "what is about to happen to production" should be
 *    obtainable without finding out.
 */
import "dotenv/config";
import { readdir } from "node:fs/promises";
import { appliedRevisions, migrate } from "../src/server/02-data/migrate.js";
import { closeDatabase, hasDatabase } from "../src/server/02-data/pool.js";

const DRY = process.argv.includes("--dry");

async function main() {
  if (!hasDatabase()) {
    console.error(
      "\n  DATABASE_URL is not set.\n\n" +
        "  Add it to .env, for example:\n" +
        "    DATABASE_URL=postgres://sentinel@localhost:5432/sentinel_dev\n",
    );
    process.exit(1);
  }

  if (DRY) {
    const done = new Set(await appliedRevisions());
    const files = (await readdir("db/migrations"))
      .filter((f) => f.endsWith(".sql"))
      .sort()
      .map((f) => f.replace(/\.sql$/, ""));

    const pending = files.filter((v) => !done.has(v));
    console.log(`\n  applied  ${done.size}`);
    console.log(`  pending  ${pending.length}\n`);
    for (const v of pending) console.log(`    would run  ${v}`);
    if (pending.length === 0) console.log("    nothing to do");
    console.log();
    return;
  }

  const outcomes = await migrate();
  const ran = outcomes.filter((o) => o.applied);

  console.log();
  for (const o of outcomes) {
    if (o.applied) console.log(`  applied  ${o.version}  (${o.ms}ms)`);
  }
  console.log(
    ran.length === 0
      ? "  nothing to apply, the database is up to date\n"
      : `\n  ${ran.length} migration${ran.length === 1 ? "" : "s"} applied\n`,
  );
}

main()
  .catch((err) => {
    console.error(`\n  ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  })
  .finally(closeDatabase);
