/**
 * ===========================================================================
 *  npm run refs - check that every citation still resolves
 * ===========================================================================
 *
 *  WHY A CITATION NEEDS CHECKING AND A COMMENT DOES NOT
 *    A dead link is worse than no link. It still LOOKS like diligence, so a
 *    reader stops there rather than going to find the real source, and the
 *    remediation advice quietly reverts to being unsourced while appearing
 *    more credible than ever.
 *
 *    Documentation gets reorganised. The OWASP Cheat Sheet Series renames
 *    sheets, NIST republishes revisions at new paths, and nothing tells the
 *    projects citing them. So the references in rules/corpus.json are
 *    treated as an external dependency that rots, which is what they are.
 *
 *  WHY IT IS A SCRIPT AND NOT A TEST
 *    The same reason `npm run probe` is. It needs the network, so as a test
 *    it would either be skipped in CI or make the suite fail on a train.
 *    The unit test beside the corpus checks the things that CAN be checked
 *    offline - that every rule HAS a reference, that the URL is https, that
 *    the host is one of the allowed authorities - and this checks the one
 *    thing that needs the internet.
 *
 *  USAGE
 *    npm run refs
 *    npm run refs -- --cwe      also check the derived CWE pages
 *
 *  EDIT THIS FILE WHEN
 *    - an authority starts refusing HEAD requests (add it to GET_ONLY)
 */
import { allRules } from "../src/server/06-ai/rules.js";
import { cweUrl } from "../src/lib/references.js";

/** Hosts that answer HEAD with an error but serve GET fine. */
const GET_ONLY = [/wiki\.sei\.cmu\.edu$/];

interface Check {
  url: string;
  cites: string[];
}

async function status(url: string): Promise<number | string> {
  const host = new URL(url).host;
  const method = GET_ONLY.some((p) => p.test(host)) ? "GET" : "HEAD";
  try {
    const res = await fetch(url, { method, redirect: "follow" });
    // A HEAD that is refused as a method rather than as a URL says nothing
    // about whether the page exists, so ask again properly.
    if (method === "HEAD" && (res.status === 403 || res.status === 405)) {
      const retry = await fetch(url, { method: "GET", redirect: "follow" });
      return retry.status;
    }
    return res.status;
  } catch (err: any) {
    return err?.message ?? "unreachable";
  }
}

async function main() {
  const rules = allRules();

  // Deduplicated: several rules share the Transport Layer Security sheet,
  // and checking it once is enough. The rules that cite it are all reported
  // together so a failure names everything it breaks.
  const byUrl = new Map<string, Check>();
  const add = (url: string, cite: string) => {
    const existing = byUrl.get(url);
    if (existing) existing.cites.push(cite);
    else byUrl.set(url, { url, cites: [cite] });
  };

  for (const rule of rules) {
    for (const ref of rule.references) add(ref.url, rule.id);
    if (process.argv.includes("--cwe")) add(cweUrl(rule.cwe)!, `${rule.id} (CWE)`);
  }

  const checks = [...byUrl.values()];
  console.log(
    `\n  Checking ${checks.length} distinct URL(s) cited by ${rules.length} rules\n`,
  );

  let broken = 0;

  // Sequential on purpose. This is twenty-odd requests against a handful of
  // volunteer-run documentation sites; there is nothing to gain by opening
  // them all at once and it is rude.
  for (const check of checks) {
    const code = await status(check.url);
    const ok = code === 200;
    if (!ok) broken++;
    console.log(
      `  ${ok ? "  " : "! "}${String(code).padEnd(12)} ${check.url}` +
        (ok ? "" : `\n      cited by: ${check.cites.join(", ")}`),
    );
  }

  if (broken === 0) {
    console.log(`\n  All ${checks.length} references resolve.\n`);
    return;
  }

  console.log(
    `\n  ${broken} reference(s) did not return 200.\n\n` +
      `  A 404 usually means the page was renamed rather than withdrawn -\n` +
      `  find where it moved to and update rules/corpus.json. Do NOT simply\n` +
      `  delete the citation: that returns the rule to being advice with no\n` +
      `  source, which is the state this was added to fix.\n`,
  );
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
