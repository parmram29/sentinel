/**
 * ===========================================================================
 *  npm run kev - refresh the CISA Known Exploited Vulnerabilities snapshot
 * ===========================================================================
 *
 *  WHY REFRESHING IS A COMMAND AND NOT A CRON JOB
 *    Updating the catalogue changes what the product reports, so it should
 *    produce a diff somebody can look at, land in a commit, and be named in
 *    an evaluation. A background refresh would make the same corpus score
 *    differently on Tuesday than Monday with nothing in the history saying
 *    why.
 *
 *    That is the same argument rules/corpus.json makes for being a file.
 *
 *  WHAT IT WRITES
 *    data/kev.json, CISA's document as published. Deliberately not reshaped
 *    into this project's own format: keeping the upstream shape means the
 *    file can be diffed against a fresh download, and a field this code does
 *    not read yet is still there when it does. 03-detect/kev.ts does the
 *    interpreting.
 *
 *  USAGE
 *    npm run kev
 *    npm run kev -- --check      report staleness without downloading
 *
 *  EDIT THIS FILE WHEN
 *    - CISA moves the feed (KEV_URL below)
 */
import fs from "node:fs";
import path from "node:path";
import { kevPath, kevCatalogue, resetKev } from "../src/server/03-detect/kev.js";

const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/** Old enough that the signal is worth doubting. CISA adds entries weekly. */
const STALE_DAYS = 30;

function daysSince(iso: string): number | null {
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return null;
  return Math.floor((Date.now() - then) / 86_400_000);
}

function report(): void {
  const catalogue = kevCatalogue();

  if (!catalogue) {
    console.log(
      `\n  No snapshot at ${kevPath()}.\n\n` +
        `  The KEV signal is off, and everything else works exactly as it does\n` +
        `  now. Run "npm run kev" to switch it on.\n`,
    );
    return;
  }

  const age = daysSince(catalogue.released);
  console.log(
    `\n  Catalogue ${catalogue.version}, released ${catalogue.released}` +
      `${age === null ? "" : ` (${age} day(s) ago)`}\n` +
      `  ${catalogue.entries.size} known exploited vulnerabilities\n`,
  );

  if (age !== null && age > STALE_DAYS)
    console.log(
      `  This is more than ${STALE_DAYS} days old. CISA adds entries most weeks,\n` +
        `  so a stale snapshot means a vulnerability being exploited today can\n` +
        `  still be reported as though nobody had ever used it.\n`,
    );
}

async function main() {
  if (process.argv.includes("--check")) {
    report();
    return;
  }

  console.log(`\n  Fetching ${KEV_URL}`);

  let res: Response;
  try {
    res = await fetch(KEV_URL);
  } catch (err: any) {
    console.log(`\n  Could not reach CISA: ${err?.message ?? err}\n`);
    process.exit(1);
  }

  if (!res.ok) {
    console.log(`\n  ${res.status} ${res.statusText} from CISA.\n`);
    process.exit(1);
  }

  const body = await res.text();

  // VALIDATE BEFORE OVERWRITING. A captive-portal login page or an error
  // document returns 200 with HTML in it, and writing that over a good
  // snapshot would turn a working signal off while looking like a success.
  let parsed: any;
  try {
    parsed = JSON.parse(body);
  } catch {
    console.log(
      `\n  CISA returned something that is not JSON, so the existing snapshot\n` +
        `  was left alone. Check whether a proxy or captive portal answered\n` +
        `  instead.\n`,
    );
    process.exit(1);
  }

  const count = Array.isArray(parsed?.vulnerabilities) ? parsed.vulnerabilities.length : 0;
  if (count === 0) {
    console.log(
      `\n  The document parsed but contains no vulnerabilities, so it was not\n` +
        `  written. The feed's shape may have changed.\n`,
    );
    process.exit(1);
  }

  const before = kevCatalogue();

  const target = kevPath();
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(parsed, null, 2) + "\n");

  resetKev();
  const after = kevCatalogue();

  console.log(`  Wrote ${target}`);

  // What CHANGED is the interesting part, and it is what makes this worth
  // being a commit: newly exploited vulnerabilities are the reason to look.
  if (before && after) {
    const added = [...after.entries.keys()].filter((cve) => !before.entries.has(cve));
    if (added.length > 0) {
      console.log(`\n  ${added.length} newly catalogued since the last snapshot:`);
      for (const cve of added.slice(0, 20)) {
        const e = after.entries.get(cve)!;
        console.log(
          `    ${cve.padEnd(18)} ${e.vendorProject} ${e.product}${e.ransomware ? "   [ransomware]" : ""}`,
        );
      }
      if (added.length > 20) console.log(`    and ${added.length - 20} more`);
    } else {
      console.log(`\n  No new entries since the last snapshot.`);
    }
  }

  report();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
