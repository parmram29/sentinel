/**
 * Test configuration.
 *
 * Tests live beside the code they cover, in __tests__ folders, so a module and
 * its tests move together.
 *
 * TWO KINDS OF TEST LIVE HERE
 *   *.test.ts              pure. No network, no database, no Express.
 *   *.integration.test.ts  needs a real PostgreSQL, and skips itself when
 *                          DATABASE_URL is unset - which is why CI stays
 *                          green with no credentials at all.
 *
 * WHY fileParallelism IS OFF
 *   Vitest runs test FILES in parallel by default, and the integration files
 *   all share one database. Their setup truncates tables, so file A would
 *   delete rows that file B was midway through asserting on - producing
 *   failures that appear only in a full run and never when a file is run
 *   alone. That is the worst kind of flake: it looks like a real bug in the
 *   code, and re-running one file "fixes" it.
 *
 *   Two ways to fix it. Give every file its own schema, which is the answer
 *   at scale and adds real machinery. Or run files one at a time, which is
 *   the answer when the whole suite takes about five seconds. The second is
 *   chosen deliberately, and the first is what to reach for when this becomes
 *   slow enough to notice.
 *
 *   Tests WITHIN a file still run in order, as they always did.
 */
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/__tests__/**/*.test.ts"],
    fileParallelism: false,
    coverage: {
      provider: "v8",
      include: ["src/server/**", "src/client/**", "src/lib/**"],
    },
  },
});
