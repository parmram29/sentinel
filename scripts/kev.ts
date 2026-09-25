
import fs from "node:fs";
import path from "node:path";
import { kevPath, kevCatalogue, resetKev } from "../src/server/03-detect/kev.js";

const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";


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
