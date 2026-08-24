/**
 * Test configuration.
 *
 * Tests live beside the code they cover, in __tests__ folders, so a module and
 * its tests move together. Everything tested here is PURE - no network, no
 * database, no Express - which is exactly why the refactor was worth doing:
 * this logic used to be unreachable inside two enormous files.
 */
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/__tests__/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/server/**", "src/client/**", "src/lib/**"],
    },
  },
});
