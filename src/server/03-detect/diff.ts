/**
 * ===========================================================================
 *  3.12  DIFFS - which lines this pull request actually touched
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    The webhook used to audit whole files. On a one-line change that means
 *    re-reading two thousand lines and reporting every problem in them at
 *    whoever made the one-line change.
 *
 *    That is not a cosmetic annoyance, it is the thing that gets a review bot
 *    turned off. A reviewer who opens a pull request and finds forty comments
 *    about code they did not write stops reading the comments, including the
 *    one about the credential they just committed.
 *
 *  THE RULE
 *    Audit the whole file - context matters, and a vulnerability introduced
 *    on line 12 may only be reachable because of line 400. But ANNOTATE only
 *    inside the changed hunks. Findings outside them are still recorded in
 *    the database, still visible in the interface, and simply not pushed at
 *    somebody who did not cause them.
 *
 *    So this module answers exactly one question: for this file, which line
 *    numbers in the NEW version did this diff touch?
 *
 *  ON THE FORMAT
 *    A unified diff hunk header looks like:
 *
 *        @@ -14,7 +14,9 @@ function findUser(email) {
 *              ^^^^^^ old        ^^^^^^ new
 *
 *    Only the new-side numbers matter: GitHub anchors a review comment to a
 *    line in the file as it will exist after merge. The old side is what the
 *    line used to be, which is not where a comment goes.
 *
 *    A count can be omitted, meaning 1: "@@ -0,0 +1 @@" is a new file with a
 *    single line. Missing that reads the count as NaN, and every comparison
 *    against NaN is false, so the hunk silently contributes nothing.
 */

export interface ChangedFile {
  /** Path in the new version. Absent for a deletion, which has nothing to annotate. */
  path: string;
  /** Line numbers in the NEW file that this diff added or modified. */
  changedLines: Set<number>;
}

/** A hunk header, or null if this is not one. */
function parseHunkHeader(line: string): { start: number; count: number } | null {
  // @@ -oldStart,oldCount +newStart,newCount @@ optional trailing context
  const m = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
  if (!m) return null;

  return {
    start: Number(m[1]),
    // An omitted count means one line, NOT zero and not NaN.
    count: m[2] === undefined ? 1 : Number(m[2]),
  };
}

/**
 * Parse a unified diff into the set of new-side lines each file changed.
 *
 * Only ADDED and CONTEXT lines advance the new-side counter, because deleted
 * lines do not exist in the new file. Only ADDED lines are recorded as
 * changed: annotating an unchanged context line would put a comment on code
 * the author did not touch, which is the failure this module exists to
 * prevent.
 */
export function parseUnifiedDiff(diff: string): ChangedFile[] {
  const files: ChangedFile[] = [];
  let current: ChangedFile | null = null;
  let newLine = 0;

  for (const raw of diff.split(/\r?\n/)) {
    // +++ b/path names the file in the NEW version. --- a/path is the old
    // name, which is wrong after a rename.
    if (raw.startsWith("+++ ")) {
      const path = raw.slice(4).trim().replace(/^b\//, "");

      // /dev/null on the new side means the file was deleted. There is
      // nothing to annotate in a file that will not exist.
      if (path === "/dev/null") {
        current = null;
        continue;
      }

      current = { path, changedLines: new Set<number>() };
      files.push(current);
      continue;
    }

    if (!current) continue;

    const hunk = parseHunkHeader(raw);
    if (hunk) {
      newLine = hunk.start;
      continue;
    }

    // "+++" is a header, already handled above. A single "+" is an addition.
    if (raw.startsWith("+")) {
      current.changedLines.add(newLine);
      newLine++;
      continue;
    }

    // A deletion consumes an old-side line and no new-side line.
    if (raw.startsWith("-")) continue;

    // "\ No newline at end of file" is a note about the previous line, not a
    // line of its own. Counting it shifts every subsequent line number by
    // one, which puts every later comment in the wrong place.
    if (raw.startsWith("\\")) continue;

    // Context: unchanged, present in both, advances the new-side counter.
    newLine++;
  }

  return files;
}

/**
 * Keep only the findings that sit inside changed lines.
 *
 * A finding with NO line number cannot be placed, so it is dropped from the
 * annotations rather than guessed at. It is still recorded in the database -
 * this decides what gets pushed at a reviewer, not what gets stored.
 */
export function withinChangedLines<T extends { lineStart?: number }>(
  findings: T[],
  changed: Set<number>,
): T[] {
  return findings.filter(
    (f) => f.lineStart != null && changed.has(f.lineStart),
  );
}
