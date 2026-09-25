
import { allRules } from "../src/server/06-ai/rules.js";
import { cweUrl } from "../src/lib/references.js";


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
