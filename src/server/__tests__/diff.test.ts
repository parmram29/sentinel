/**
 * Diff parsing (section 3.12).
 *
 * WHY THE LINE ARITHMETIC MATTERS MORE THAN IT LOOKS
 *   Every number here becomes the anchor for a review comment. Off by one and
 *   the comment lands on the line above the vulnerability, which reads as a
 *   tool that does not know what it is talking about. Off by more and it
 *   lands on somebody else's code.
 */
import { describe, expect, it } from "vitest";
import { parseUnifiedDiff, withinChangedLines } from "../03-detect/diff.js";

const lines = (diff: string, path: string) =>
  [...(parseUnifiedDiff(diff).find((f) => f.path === path)?.changedLines ?? [])].sort(
    (a, b) => a - b,
  );

describe("3.12 which lines a hunk touched", () => {
  it("records added lines at their new-file numbers", () => {
    const diff = [
      "--- a/src/api.js",
      "+++ b/src/api.js",
      "@@ -10,3 +10,5 @@",
      " const a = 1;",
      "+const b = 2;",
      "+const c = 3;",
      " const d = 4;",
    ].join("\n");

    // Context on 10, additions on 11 and 12.
    expect(lines(diff, "src/api.js")).toEqual([11, 12]);
  });

  it("does not count deleted lines against the new file", () => {
    // A deletion consumes an old-side line and no new-side line. Counting it
    // would push every later number down by one.
    const diff = [
      "--- a/x.js",
      "+++ b/x.js",
      "@@ -1,4 +1,3 @@",
      " keep",
      "-gone",
      " keep",
      "+added",
    ].join("\n");

    // keep=1, gone consumes nothing, keep=2, added=3.
    expect(lines(diff, "x.js")).toEqual([3]);
  });

  it("reads a hunk with no count as one line", () => {
    // "@@ -0,0 +1 @@" is a new file with a single line. Reading the missing
    // count as NaN makes every comparison false and the hunk vanishes.
    const diff = ["--- /dev/null", "+++ b/new.js", "@@ -0,0 +1 @@", "+only"].join("\n");
    expect(lines(diff, "new.js")).toEqual([1]);
  });

  it("handles several hunks in one file", () => {
    const diff = [
      "--- a/y.js",
      "+++ b/y.js",
      "@@ -1,2 +1,3 @@",
      " a",
      "+b",
      " c",
      "@@ -50,2 +51,3 @@",
      " x",
      "+y",
      " z",
    ].join("\n");

    expect(lines(diff, "y.js")).toEqual([2, 52]);
  });

  it("does not let the no-newline marker shift the count", () => {
    // "\ No newline at end of file" is a note about the previous line. Count
    // it as a line and every later comment lands one row too low.
    const diff = [
      "--- a/z.js",
      "+++ b/z.js",
      "@@ -1,2 +1,3 @@",
      " a",
      "+b",
      "\\ No newline at end of file",
      "+c",
    ].join("\n");

    expect(lines(diff, "z.js")).toEqual([2, 3]);
  });

  it("takes the new path on a rename, not the old one", () => {
    const diff = [
      "--- a/old-name.js",
      "+++ b/new-name.js",
      "@@ -1,1 +1,2 @@",
      " a",
      "+b",
    ].join("\n");

    const files = parseUnifiedDiff(diff);
    expect(files.map((f) => f.path)).toEqual(["new-name.js"]);
  });

  it("ignores a deleted file, which has nothing to annotate", () => {
    const diff = ["--- a/gone.js", "+++ /dev/null", "@@ -1,2 +0,0 @@", "-a", "-b"].join(
      "\n",
    );
    expect(parseUnifiedDiff(diff)).toEqual([]);
  });

  it("separates two files in one diff", () => {
    const diff = [
      "--- a/one.js",
      "+++ b/one.js",
      "@@ -1,1 +1,2 @@",
      " a",
      "+first",
      "--- a/two.js",
      "+++ b/two.js",
      "@@ -10,1 +10,2 @@",
      " a",
      "+second",
    ].join("\n");

    expect(lines(diff, "one.js")).toEqual([2]);
    expect(lines(diff, "two.js")).toEqual([11]);
  });

  it("returns nothing for an empty or unparseable diff", () => {
    expect(parseUnifiedDiff("")).toEqual([]);
    expect(parseUnifiedDiff("not a diff at all")).toEqual([]);
  });
});

describe("3.12 filtering findings to the diff", () => {
  const changed = new Set([10, 11, 12]);

  it("keeps a finding on a changed line", () => {
    expect(withinChangedLines([{ lineStart: 11 }], changed)).toHaveLength(1);
  });

  it("drops a finding on code the author did not touch", () => {
    // The finding is still stored. It is simply not pushed at somebody who
    // did not cause it, which is what stops a review bot being muted.
    expect(withinChangedLines([{ lineStart: 400 }], changed)).toEqual([]);
  });

  it("drops a finding that cannot be placed, rather than guessing", () => {
    expect(withinChangedLines([{ lineStart: undefined }], changed)).toEqual([]);
  });
});
