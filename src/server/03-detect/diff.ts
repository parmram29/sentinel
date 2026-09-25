

export interface ChangedFile {
  
  path: string;
  
  changedLines: Set<number>;
}

/** A hunk header, or null if this is not one. */
function parseHunkHeader(line: string): { start: number; count: number } | null {
  // @@ -oldStart,oldCount +newStart,newCount @@ optional trailing context
  const m = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
  if (!m) return null;

  return {
    start: Number(m[1]),
    
    count: m[2] === undefined ? 1 : Number(m[2]),
  };
}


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

    
    newLine++;
  }

  return files;
}


export function withinChangedLines<T extends { lineStart?: number }>(
  findings: T[],
  changed: Set<number>,
): T[] {
  return findings.filter(
    (f) => f.lineStart != null && changed.has(f.lineStart),
  );
}
