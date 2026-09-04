/**
 * ===========================================================================
 *  RESUME - where the unfinished work is
 * ===========================================================================
 *
 *  THE PROBLEM THIS SOLVES
 *    Every parked decision, blocked measurement and accepted limitation in
 *    this project lived in documentation and in somebody's memory. The code
 *    said nothing. Open src/lib/risk.ts cold and there is no sign that the
 *    model constant is a placeholder waiting on a measurement, or that
 *    changing it moves the ranking.
 *
 *    54 of 99 source files carry an "EDIT THIS FILE WHEN" note, which says
 *    what would make you edit the file. None of them said what was left
 *    undone in it. Those are different questions and the second is the one
 *    you need after a month away.
 *
 *  WHY THE INDEX IS GENERATED AND NOT WRITTEN
 *    A hand-kept list of outstanding work is wrong within a fortnight: the
 *    code moves and the list does not. So the markers live in the source,
 *    beside the thing they describe, and docs/RESUME.md is produced FROM
 *    them. There is one copy of the truth and it sits where the work is.
 *
 *    resume.test.ts then fails if the committed index does not match what
 *    the markers currently say, which is the same guard loadCorpus() uses
 *    when a corpus file has no label: a silent disagreement between two
 *    files is worse than an error.
 *
 *  THE FORMAT
 *      RESUME(some-id) BLOCKED
 *        Prose, indented, until the comment block ends.
 *
 *    Three states, and the distinction is who has to act:
 *
 *      BLOCKED   cannot proceed here without something external - a key, a
 *                provider, a decision from somebody else.
 *      PARKED    deliberately not built. The reasoning is written down and
 *                the work is real, but it was scoped out on purpose.
 *      KNOWN     an accepted limitation that is not going to be fixed now,
 *                and is deliberately left visible rather than hidden.
 *
 *    A thing that is merely not done yet gets no marker. This file is for
 *    work somebody decided about, not for a backlog.
 *
 *  USAGE
 *      npm run resume            print the outstanding work
 *      npm run resume -- --write regenerate docs/RESUME.md
 *
 *  EDIT THIS FILE WHEN
 *    - a new marker state is needed (add it to STATES, and say what it means)
 */
import { readdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, "..");
export const INDEX_PATH = path.join(ROOT, "docs", "RESUME.md");

/** Ordered by how much they should worry a reader. */
const STATES = ["BLOCKED", "PARKED", "KNOWN"] as const;
export type State = (typeof STATES)[number];

const SEARCH_DIRS = ["src", "db", "scripts", "eval"];
const EXTENSIONS = new Set([".ts", ".tsx", ".sql", ".json", ".md"]);

/** Directories whose contents are not ours to annotate. */
const SKIP = new Set(["node_modules", "dist", ".git", "corpus"]);

export interface Marker {
  id: string;
  state: State;
  file: string;
  line: number;
  body: string[];
}

const HEADER = new RegExp(`RESUME\\(([a-z0-9-]+)\\)\\s+(${STATES.join("|")})\\s*$`);

/**
 * Strip whatever comment syntax the file uses.
 *
 * The markers live in four different comment styles across .ts, .sql and
 * .md, and the parser should not care which. Leading punctuation goes; the
 * relative indentation that shapes the prose stays.
 */
function decomment(line: string): string {
  return line.replace(/^\s*(?:\*|\/\/|--|#)?\s?/, "").trimEnd();
}

function parse(file: string, text: string): Marker[] {
  const lines = text.split("\n");
  const found: Marker[] = [];

  for (let i = 0; i < lines.length; i++) {
    const match = HEADER.exec(lines[i]);
    if (!match) continue;

    // INDENTATION IS WHAT ENDS THE BLOCK, and the first parser got this
    // wrong. It tried to stop at the next all-caps heading, which never
    // matched because decommenting leaves a leading space - so every marker
    // swallowed the rest of its file's documentation and docs/RESUME.md came
    // out four times the length of the actual outstanding work.
    //
    // The convention is that a marker's prose is indented under its header,
    // exactly as the surrounding files already write their own sections. So
    // the body is every following line indented FURTHER than the header, and
    // the first line back at the header's own indent ends it. That needs no
    // list of heading shapes to keep up to date.
    const headerIndent = indentOf(decomment(lines[i]));

    const body: string[] = [];
    for (let j = i + 1; j < lines.length; j++) {
      const raw = lines[j];

      // The end of the comment, or code, ends the marker either way.
      if (/^\s*\*\//.test(raw)) break;
      if (!/^\s*(?:\*|\/\/|--|#)/.test(raw)) break;
      if (HEADER.test(raw)) break;

      const cleaned = decomment(raw);

      // A blank line is kept only if the prose continues under it, so a
      // marker does not end up with the gap before the next section.
      if (cleaned.trim() === "") {
        const next = lines[j + 1];
        if (!next || !/^\s*(?:\*|\/\/|--|#)/.test(next)) break;
        if (indentOf(decomment(next)) <= headerIndent) break;
        body.push("");
        continue;
      }

      if (indentOf(cleaned) <= headerIndent) break;
      body.push(cleaned);
    }

    found.push({
      id: match[1],
      state: match[2] as State,
      file,
      line: i + 1,
      body: dedent(trimBlank(body)),
    });
  }

  return found;
}

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

/** Remove the shared leading indent, so the index reads as prose. */
function dedent(lines: string[]): string[] {
  const widths = lines.filter((l) => l.trim()).map(indentOf);
  const common = widths.length ? Math.min(...widths) : 0;
  return lines.map((l) => (l.trim() ? l.slice(common) : ""));
}

function trimBlank(lines: string[]): string[] {
  const out = [...lines];
  while (out.length && out[0].trim() === "") out.shift();
  while (out.length && out[out.length - 1].trim() === "") out.pop();
  return out;
}

async function* walk(dir: string): AsyncGenerator<string> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (SKIP.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(full);
    else if (EXTENSIONS.has(path.extname(entry.name))) yield full;
  }
}

/** Every marker in the project, worst state first, then by file. */
export async function collect(): Promise<Marker[]> {
  const markers: Marker[] = [];

  for (const dir of SEARCH_DIRS) {
    for await (const file of walk(path.join(ROOT, dir))) {
      const rel = path.relative(ROOT, file);

      // This file defines the format, so its own examples are not markers.
      if (rel === path.join("scripts", "resume.ts")) continue;

      markers.push(...parse(rel, await readFile(file, "utf8")));
    }
  }

  return markers.sort(
    (a, b) =>
      STATES.indexOf(a.state) - STATES.indexOf(b.state) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );
}

const EXPLAIN: Record<State, string> = {
  BLOCKED:
    "Cannot proceed without something external: a key, a provider, or a decision.",
  PARKED:
    "Deliberately not built. The reasoning is recorded and the work is real.",
  KNOWN:
    "An accepted limitation, left visible rather than hidden.",
};

export function render(markers: Marker[]): string {
  const out: string[] = [
    "# Where to pick this up",
    "",
    "**Generated by `npm run resume`. Do not edit by hand.**",
    "",
    "Every entry here is a `RESUME(...)` marker in the source, beside the code",
    "it describes. The markers are the truth; this file is a view of them, and",
    "`resume.test.ts` fails if the two disagree.",
    "",
    "A thing that is merely not done yet gets no marker. This is work somebody",
    "decided about.",
    "",
  ];

  if (markers.length === 0) {
    out.push("Nothing outstanding.", "");
    return out.join("\n");
  }

  out.push("| | | |", "|---|---|---|");
  for (const state of STATES) {
    const n = markers.filter((m) => m.state === state).length;
    if (n > 0) out.push(`| **${state}** | ${n} | ${EXPLAIN[state]} |`);
  }
  out.push("");

  let current: State | null = null;
  for (const m of markers) {
    if (m.state !== current) {
      current = m.state;
      out.push(`## ${current}`, "");
    }

    out.push(`### ${m.id}`, "", `\`${m.file}:${m.line}\``, "");
    for (const line of m.body) out.push(line);
    out.push("");
  }

  return out.join("\n");
}

async function main() {
  const markers = await collect();
  const text = render(markers);

  if (process.argv.includes("--write")) {
    await writeFile(INDEX_PATH, text, "utf8");
    console.log(
      `\n  Wrote docs/RESUME.md with ${markers.length} marker${markers.length === 1 ? "" : "s"}.\n`,
    );
    return;
  }

  console.log(`\n  Outstanding work, ${markers.length} marker(s)\n`);
  for (const state of STATES) {
    const group = markers.filter((m) => m.state === state);
    if (group.length === 0) continue;
    console.log(`  ${state}`);
    for (const m of group) {
      console.log(`    ${m.id.padEnd(24)} ${m.file}:${m.line}`);
      if (m.body[0]) console.log(`      ${m.body[0]}`);
    }
    console.log();
  }
  console.log("  npm run resume -- --write   to regenerate docs/RESUME.md\n");
}

// Only when run directly, so the test can import collect() and render().
if (process.argv[1] && path.resolve(process.argv[1]).endsWith("resume.ts")) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
