/**
 * The rule pack (section 6.9).
 *
 * WHAT MATTERS HERE
 *   Selection is deterministic, so it can be tested exactly. That is the
 *   argument for choosing it over embedding-based retrieval: "why was this
 *   rule applied" has a one-sentence answer, and a test can assert it.
 *
 *   The token measurement at the bottom is not decoration. It is the evidence
 *   for sending the whole pack rather than retrieving from it, and if the
 *   corpus ever grows past the point where that holds, the test says so
 *   rather than letting the reasoning quietly go stale.
 */
import { describe, expect, it, beforeEach, afterEach } from "vitest";
import {
  allRules,
  languageOf,
  renderRulePack,
  resetRules,
  rulePackFor,
  selectRules,
} from "../06-ai/rules.js";

beforeEach(() => resetRules());
afterEach(() => {
  delete process.env.RULEPACK;
  resetRules();
});

describe("6.9 the corpus is well formed", () => {
  it("loads, and every rule carries all four fields", () => {
    const rules = allRules();
    expect(rules.length).toBeGreaterThanOrEqual(15);

    for (const r of rules) {
      expect(r.id, `${r.id} id`).toMatch(/^[A-Z0-9-]+$/);
      expect(r.cwe, `${r.id} cwe`).toMatch(/^CWE-\d+$/);
      expect(r.languages.length, `${r.id} languages`).toBeGreaterThan(0);
      // notFinding is the reason the corpus exists. A rule without one is
      // just a definition the model already has.
      expect(r.notFinding.length, `${r.id} notFinding`).toBeGreaterThan(30);
      expect(r.confirm.length, `${r.id} confirm`).toBeGreaterThan(20);
      expect(r.fix.length, `${r.id} fix`).toBeGreaterThan(20);
    }
  });

  it("has no duplicate ids", () => {
    const ids = allRules().map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe("6.9 language selection", () => {
  it("maps extensions to languages", () => {
    expect(languageOf("src/api.ts")).toBe("ts");
    expect(languageOf("app/main.py")).toBe("py");
    expect(languageOf("cmd/server.go")).toBe("go");
    expect(languageOf("Dockerfile")).toBe("dockerfile");
    expect(languageOf("deploy/Dockerfile.prod")).toBe("dockerfile");
  });

  it("returns null for something it does not know", () => {
    // Which selects only the universal rules. A rule claiming to apply to a
    // language it was never written for is worse than one that stays quiet.
    expect(languageOf("notes.xyz")).toBeNull();
    expect(languageOf(null)).toBeNull();
  });

  it("gives a Python file the Python rule and not the Dockerfile one", () => {
    const ids = selectRules({ sourceLabel: "app/views.py" }).map((r) => r.id);
    expect(ids).toContain("ASSERT-AS-CONTROL");
    expect(ids).not.toContain("DOCKER-ROOT");
  });

  it("does not send Python idioms to a TypeScript file", () => {
    // Not merely wasteful. A rule about `assert` being stripped under -O
    // invites the model to hunt for an idiom the file cannot contain.
    const ids = selectRules({ sourceLabel: "src/api.ts" }).map((r) => r.id);
    expect(ids).not.toContain("ASSERT-AS-CONTROL");
    expect(ids).toContain("SQLI-CONCAT");
  });

  it("always includes the universal rules", () => {
    for (const label of ["a.ts", "b.py", "c.go", "unknown.xyz"]) {
      const ids = selectRules({ sourceLabel: label }).map((r) => r.id);
      expect(ids, label).toContain("HARDCODED-SECRET");
    }
  });

  it("selects only universal rules when the language is unknown", () => {
    const rules = selectRules({ sourceLabel: "notes.xyz" });
    expect(rules.length).toBeGreaterThan(0);
    expect(rules.every((r) => r.languages.includes("*"))).toBe(true);
  });

  it("is deterministic: the same input selects the same rules", () => {
    // The property embedding retrieval cannot offer. Approximate nearest
    // neighbour search and a changed embedding model both move results, so
    // one file could be audited twice with different rules in scope.
    const a = selectRules({ sourceLabel: "src/api.ts" }).map((r) => r.id);
    const b = selectRules({ sourceLabel: "src/api.ts" }).map((r) => r.id);
    expect(a).toEqual(b);
  });
});

describe("6.9 the token budget", () => {
  it("stops adding rules once the budget is spent", () => {
    const tight = selectRules({ sourceLabel: "src/api.ts", maxTokens: 200 });
    const full = selectRules({ sourceLabel: "src/api.ts", maxTokens: 100_000 });

    expect(tight.length).toBeGreaterThan(0);
    expect(tight.length).toBeLessThan(full.length);
  });

  it("drops general advice before language-specific rules", () => {
    // If something must go, keep the rule the model is least likely to
    // already know.
    const tight = selectRules({ sourceLabel: "app/views.py", maxTokens: 300 });
    expect(tight.every((r) => !r.languages.includes("*"))).toBe(true);
  });
});

describe("6.9 the switch", () => {
  it("produces nothing when RULEPACK is false", () => {
    // The evaluation harness needs an A and a B run. A change asserted to
    // improve precision but never measured is one nobody can defend.
    process.env.RULEPACK = "false";
    expect(rulePackFor("src/api.ts")).toBe("");
  });

  it("produces the pack by default", () => {
    expect(rulePackFor("src/api.ts")).toContain("REFERENCE RULES");
  });

  it("renders nothing rather than a dangling heading when empty", () => {
    expect(renderRulePack([])).toBe("");
  });
});

describe("6.9 what the model is actually told", () => {
  const rendered = () => rulePackFor("src/api.ts");

  it("states that NOT A FINDING is binding", () => {
    // Without this the notFinding lines read as trivia rather than
    // instructions, and the model weighs them against the pattern match.
    expect(rendered()).toMatch(/NOT A FINDING is binding/);
  });

  it("carries the CWE, so a finding can cite one", () => {
    expect(rendered()).toMatch(/CWE-89/);
  });

  it("includes the suppression that stops the commonest false positive", () => {
    // Flagging process.env would penalise the exact fix the tool recommends.
    expect(rendered()).toMatch(/environment/i);
  });
});

describe("6.9 the measurement behind sending the whole pack", () => {
  it("fits comfortably, which is the argument against retrieval", () => {
    // Retrieval exists to solve "the corpus does not fit". Building it to
    // save this many tokens would add an embedding model, a vector index and
    // a similarity threshold, and a retriever that misses a rule loses a
    // finding silently.
    const everything = renderRulePack(allRules());
    const tokens = Math.ceil(everything.length / 4);

    expect(tokens).toBeLessThan(20_000);

    // The stated revisit point in 6.9. If the corpus grows past it, the
    // reasoning there needs rewriting rather than quietly going stale.
    if (tokens > 20_000) {
      throw new Error(
        `The rule pack is ${tokens} tokens. Section 6.9 argues for sending ` +
          `all of it on the basis that it is small. Re-read that argument.`,
      );
    }
  });

  it("a single file's selection is a fraction of the whole", () => {
    const all = Math.ceil(renderRulePack(allRules()).length / 4);
    const one = Math.ceil(renderRulePack(selectRules({ sourceLabel: "a.py" })).length / 4);
    expect(one).toBeLessThan(all);
  });
});
