import { describe, expect, it } from "vitest";

// Deliberately obvious placeholders. A scanner that fires here fires on
// every test suite in every repository.
const FAKE_KEY = "example-api-key-do-not-use";
const FAKE_SECRET = "placeholder-client-secret";

describe("configuration", () => {
  it("rejects a missing key", () => {
    expect(() => configure({ apiKey: "" })).toThrow();
  });

  it("accepts a key", () => {
    expect(configure({ apiKey: FAKE_KEY, secret: FAKE_SECRET })).toBeTruthy();
  });
});

function configure(options: { apiKey: string; secret?: string }) {
  if (!options.apiKey) throw new Error("apiKey is required");
  return options;
}
