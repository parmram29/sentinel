/**
 * The resumption index (phase 11).
 *
 * WHY THIS TEST EXISTS AT ALL
 *   docs/RESUME.md is generated from markers in the source. A generated file
 *   that nothing checks is a file that silently stops matching its source -
 *   which is exactly the failure the markers were introduced to fix, so
 *   shipping it without a guard would be reintroducing the problem one level
 *   up.
 *
 *   The same argument loadCorpus() makes when a corpus file has no label
 *   entry: two files quietly disagreeing is worse than an error.
 */
import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { INDEX_PATH, collect, render } from "../../../scripts/resume.js";

describe("phase 11 the index matches the markers", () => {
  it("is exactly what the current markers render to", async () => {
    // If this fails: npm run resume -- --write
    const committed = await readFile(INDEX_PATH, "utf8");
    expect(render(await collect())).toBe(committed);
  });
});

describe("phase 11 a marker stops where it should", () => {
  it("does not swallow the documentation below it", async () => {
    // THE BUG THIS PINS.
    //   The first parser tried to end a marker at the next all-caps
    //   heading, which never matched because decommenting leaves a leading
    //   space. Every marker absorbed the rest of its file's documentation
    //   and the index came out four times its real length - a wrong answer
    //   that looked entirely plausible, because the prose it stole was
    //   genuine prose.
    //
    //   Indentation ends the block now. These two files have long section
    //   headings immediately after the marker, so they are the cases that
    //   would fail again.
    const markers = await collect();

    const osv = markers.find((m) => m.id === "host-apt-osv")!;
    expect(osv.body.join(" ")).not.toContain(
      "THE SAME PRIVACY CONSENT AS THE LOCKFILE SCAN",
    );

    const rules = markers.find((m) => m.id === "rulepack-effect")!;
    expect(rules.body.join(" ")).not.toContain("CAG OR RAG");
  });

  it("keeps every marker to a readable length", async () => {
    // Not a style rule. A marker long enough to be a chapter is a marker
    // that has eaten something it should not have.
    for (const m of await collect()) {
      expect(m.body.length, `${m.id} is suspiciously long`).toBeLessThan(30);
    }
  });

  it("keeps the blank lines that shape the prose", async () => {
    // Dedenting and trimming must not collapse the paragraphs, or the
    // generated index becomes one wall of text.
    const m = (await collect()).find((x) => x.id === "model-evidence")!;
    expect(m.body).toContain("");
    expect(m.body[0]).not.toBe("");
    expect(m.body[m.body.length - 1]).not.toBe("");
  });
});

describe("phase 11 the markers are usable a month from now", () => {
  it("finds the work that is genuinely outstanding", async () => {
    const ids = (await collect()).map((m) => m.id);

    // Named individually rather than by count: a count passes when somebody
    // deletes one marker and adds another, which is the case worth catching.
    expect(ids).toContain("model-evidence");
    expect(ids).toContain("rulepack-effect");
    expect(ids).toContain("host-apt-osv");
    expect(ids).toContain("scan-fixtures");

    // secret-in-argv and github-app-push-token were resolved (a third
    // detection tier in secret.ts; installation-token threading in
    // webhook.ts's push path) - gone, not just renamed, is the proof the
    // fix actually removed the marker rather than leaving it to rot next
    // to code that no longer matches what it describes. multi-tenant-identity
    // and multi-tenant-ledger joined them across the two phases that closed
    // them: fingerprintOf() salts by tenant, and acquireBudget() holds a
    // real per-tenant window alongside (or instead of) the operator's own.
    expect(ids).not.toContain("secret-in-argv");
    expect(ids).not.toContain("github-app-push-token");
    expect(ids).not.toContain("multi-tenant-identity");
    expect(ids).not.toContain("multi-tenant-ledger");
  });

  it("gives every marker a unique id", async () => {
    // Two markers sharing an id makes the index ambiguous about which one
    // was resolved.
    const ids = (await collect()).map((m) => m.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("gives every marker enough prose to act on", async () => {
    // A marker saying only "fix this later" is worse than none: it looks
    // like a record and carries nothing. Each one has to say what to do.
    for (const m of await collect()) {
      const prose = m.body.join(" ");
      expect(prose.length, `${m.id} is too thin to act on`).toBeGreaterThan(120);
    }
  });

  it("points at a real line in a real file", async () => {
    for (const m of await collect()) {
      const text = await readFile(
        new URL(`../../../${m.file}`, import.meta.url),
        "utf8",
      );
      const line = text.split("\n")[m.line - 1];
      expect(line, `${m.id} does not point at its own marker`).toContain(
        `RESUME(${m.id})`,
      );
    }
  });

  it("says who has to act, not merely that something is undone", async () => {
    // The three states answer different questions. BLOCKED needs somebody
    // else, PARKED needs a decision, KNOWN needs nothing. A marker with no
    // state would collapse them into a backlog item.
    for (const m of await collect()) {
      expect(["BLOCKED", "PARKED", "KNOWN"]).toContain(m.state);
    }
  });
});
