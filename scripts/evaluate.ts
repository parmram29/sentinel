
import { loadCorpus, type Case } from "../src/eval/corpus.js";
import { runHostCorpus } from "../src/eval/host-corpus.js";
import { measureCorroborationLift, type JudgedCase } from "../src/eval/corroboration-lift.js";
import { judge, pct, summarise, type Judgement } from "../src/eval/metrics.js";
import { formatInterval, wilson } from "../src/lib/statistics.js";
import { DETECTOR_EVIDENCE } from "../src/lib/risk.js";
import { extractFeatures, FEATURE_NAMES, toVector } from "../src/lib/features.js";
import { scanForSecrets } from "../src/server/03-detect/secret.js";
import { classifyAuditError, type AuditErrorKind } from "../src/server/06-ai/errors.js";
import type { Finding } from "../src/types.js";

const WITH_MODEL = process.argv.includes("--model");
const VERBOSE = process.argv.includes("--verbose");











if (process.argv.includes("--no-rules")) process.env.RULEPACK = "false";

const ASSUME_YES = process.argv.includes("--yes");


function argNumber(flag: string, fallback: number): number {
  const i = process.argv.indexOf(flag);
  const raw = i >= 0 ? process.argv[i + 1] : undefined;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : fallback;
}
const CONCURRENCY = WITH_MODEL ? argNumber("--concurrency", 4) : 1;


function argString(flag: string): string | undefined {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : undefined;
}
const DUMP_TO = argString("--dump");


async function confirmSpend(cases: Case[]): Promise<boolean> {
  const { estimateCost } = await import("../src/lib/estimate.js");
  const { MAX_TOKENS } = await import("../src/server/01-config/limits.js");
  const { OPERATOR_MODEL, rateFor } = await import("../src/server/01-config/models.js");

  const rate = rateFor(OPERATOR_MODEL);
  const worstCase = cases.reduce(
    (sum, c) => sum + estimateCost(c.source.length, MAX_TOKENS, rate),
    0,
  );

  console.log(`  model      ${OPERATOR_MODEL}`);
  console.log(
    `  cost       up to $${worstCase.toFixed(4)} for ${cases.length} files`,
  );
  console.log(
    `             (worst case: every audit uses the full ${MAX_TOKENS.toLocaleString()} output tokens)`,
  );
  console.log();

  if (ASSUME_YES) return true;

  
  
  if (worstCase < 0.25) return true;

  
  
  
  
  
  if (!process.stdin.isTTY) {
    console.log(
      `  Refusing: this would spend money and there is no terminal to confirm at.\n` +
        `  Pass --yes if you meant it.`,
    );
    return false;
  }

  process.stdout.write(`  Continue? [y/N] `);
  const answer = await new Promise<string>((resolve) => {
    process.stdin.resume();
    process.stdin.once("data", (d) => {
      process.stdin.pause();
      resolve(d.toString().trim().toLowerCase());
    });
  });

  return answer === "y" || answer === "yes";
}


function deterministic(kase: Case): Finding[] {
  return scanForSecrets(kase.source, { sourceLabel: kase.name });
}

async function withModel(kase: Case): Promise<Finding[]> {
  const { runAudit } = await import("../src/server/06-ai/audit.js");
  const { MAX_TOKENS } = await import("../src/server/01-config/limits.js");
  const { OPERATOR_MODEL } = await import("../src/server/01-config/models.js");

  
  
  
  const outcome = await runAudit(kase.source, OPERATOR_MODEL, MAX_TOKENS, kase.name);
  const report = outcome.report as { findings?: Finding[] };
  return report.findings ?? [];
}

function bar(value: number, width = 24): string {
  const filled = Math.round(value * width);
  return `${"#".repeat(filled)}${".".repeat(width - filled)}`;
}

async function main() {
  const cases = await loadCorpus();

  
  
  
  
  const active = new Set<string>(["secret"]);
  if (WITH_MODEL) active.add("model");

  const scored: Case[] = cases.map((c) => ({
    ...c,
    labels: c.labels.filter((l) => active.has(l.detector)),
  }));

  console.log(`\n  Sentinel evaluation`);
  console.log(`  corpus     ${cases.length} files`);
  console.log(`  detectors  ${[...active].join(", ")}`);
  if (WITH_MODEL)
    console.log(
      `  rule pack  ${process.env.RULEPACK === "false" ? "OFF (--no-rules)" : "on"}`,
    );
  if (!WITH_MODEL)
    console.log(`             (model excluded; pass --model to include it)`);
  console.log();

  if (WITH_MODEL && !(await confirmSpend(scored))) {
    console.log("  Cancelled. Nothing was spent.\n");
    return;
  }

  
  
  const { OPERATOR_MODEL } = await import("../src/server/01-config/models.js");

  const judgements: Judgement[] = [];
  
  
  
  const judgedCases: JudgedCase[] = [];
  const failed: Array<{ name: string; reason: string }> = [];
  const dataset: Array<{
    label: 0 | 1;
    case: string;
    cwe: string | null;
    severity: string | null;
    detector: string;
    features: number[];
  }> = [];

  
  const FATAL: AuditErrorKind[] = ["auth", "quota", "model"];
  const ABORT_AFTER = 3;
  let fatalStreak = 0;
  let abortReason: string | null = null;

  interface Row {
    line: string;
    extra: string[];
  }
  const rows: Array<Row | null> = new Array(scored.length).fill(null);

  function renderJudgement(kase: Case, j: Judgement): Row {
    const ok = j.falsePositives === 0 && j.falseNegatives === 0;
    const mark = ok ? "  ok  " : "  --  ";
    const detail = ok
      ? kase.clean
        ? "clean, and quiet"
        : `found ${j.truePositives}`
      : `${j.truePositives} found, ${j.falseNegatives} missed, ${j.falsePositives} spurious`;

    const extra: string[] = [];
    if (VERBOSE) {
      for (const m of j.missed)
        extra.push(`         MISSED   ${m.cwe} line ${m.line}  ${m.note}`);
      for (const sp of j.spurious)
        extra.push(
          `         SPURIOUS ${sp.cwe ?? "no cwe"} line ${sp.lineStart ?? "?"}  ${sp.finding.slice(0, 70)}`,
        );
    }
    return { line: `${mark}${kase.name.padEnd(26)} ${detail}`, extra };
  }

  
  
  
  
  
  
  
  
  
  let flushed = 0;
  function flush() {
    while (flushed < rows.length && rows[flushed]) {
      const row = rows[flushed]!;
      console.log(row.line);
      for (const e of row.extra) console.log(e);
      flushed++;
    }
  }

  let cursor = 0;
  async function worker() {
    for (;;) {
      if (abortReason) return;
      const i = cursor++;
      if (i >= scored.length) return;
      const kase = scored[i];

      try {
        const findings = WITH_MODEL
          ? [...deterministic(kase), ...(await withModel(kase))]
          : deterministic(kase);

        const j = judge(kase, findings);
        judgements.push(j);
        const realSet = new Set<Finding>(j.matched);
        judgedCases.push({ findings, isReal: (f) => realSet.has(f) });
        rows[i] = renderJudgement(kase, j);
        fatalStreak = 0;

        
        
        
        
        
        if (DUMP_TO) {
          const context = { sourceLabel: kase.name, findingsInSameFile: findings.length };
          for (const [label, group] of [
            [1, j.matched],
            [0, j.spurious],
          ] as const) {
            for (const f of group) {
              dataset.push({
                label,
                case: kase.name,
                cwe: f.cwe ?? null,
                severity: f.severity ?? null,
                detector: f.detector ?? "model",
                features: toVector(extractFeatures(f, context)),
              });
            }
          }
        }
      } catch (err: any) {
        const { kind } = classifyAuditError(err, OPERATOR_MODEL);
        const reason = String(err?.message ?? err).slice(0, 120);
        failed.push({ name: kase.name, reason });
        rows[i] = { line: `  !!  ${kase.name.padEnd(26)} ${reason}`, extra: [] };

        if (FATAL.includes(kind)) {
          fatalStreak++;
          if (fatalStreak >= ABORT_AFTER && !abortReason) {
            abortReason = `${ABORT_AFTER} consecutive ${kind} failures - asking again cannot fix this`;
          }
        } else {
          fatalStreak = 0;
        }
      }

      flush();
    }
  }

  const lanes = Math.max(1, Math.min(CONCURRENCY, scored.length));
  await Promise.all(Array.from({ length: lanes }, () => worker()));
  flush();

  if (abortReason) {
    
    
    for (let i = 0; i < scored.length; i++) {
      if (!rows[i]) failed.push({ name: scored[i].name, reason: "not attempted, run aborted" });
    }
    console.log(`\n  ABORTED: ${abortReason}.`);
    console.log(`  Fix the provider account, then run this again.`);
  }

  if (DUMP_TO && dataset.length > 0) {
    const { writeFile } = await import("node:fs/promises");

    
    
    
    const lines = [
      JSON.stringify({ featureNames: FEATURE_NAMES, rows: dataset.length }),
      ...dataset.map((r) => JSON.stringify(r)),
    ];
    await writeFile(DUMP_TO, lines.join("\n") + "\n", "utf8");

    const positives = dataset.filter((r) => r.label === 1).length;
    console.log(
      `\n  Wrote ${dataset.length} labelled findings to ${DUMP_TO} ` +
        `(${positives} real, ${dataset.length - positives} false).`,
    );
  }

  
  
  
  const completed = scored.filter((c) => !failed.some((f) => f.name === c.name));
  const m = summarise(judgements, completed);

  console.log(`\n  ${"-".repeat(52)}`);

  
  
  
  
  
  if (failed.length > 0) {
    console.log(
      `  INCOMPLETE: ${failed.length} of ${scored.length} file(s) failed and are not in these numbers.`,
    );
    for (const f of failed) console.log(`    ${f.name.padEnd(26)} ${f.reason}`);
    console.log(
      `  Everything below is measured over the ${completed.length} that finished.`,
    );
    console.log();
  }

  console.log(`  true positives   ${m.truePositives}`);
  console.log(`  false positives  ${m.falsePositives}`);
  console.log(`  false negatives  ${m.falseNegatives}`);
  console.log();
  console.log(`  precision  ${bar(m.precision)}  ${pct(m.precision)}`);
  console.log(`  recall     ${bar(m.recall)}  ${pct(m.recall)}`);
  console.log(`  F1         ${bar(m.f1)}  ${pct(m.f1)}`);

  
  
  
  
  
  
  
  
  
  const precisionCI = wilson(m.truePositives, m.truePositives + m.falsePositives);
  const recallCI = wilson(m.truePositives, m.truePositives + m.falseNegatives);

  console.log();
  console.log(`  precision  ${formatInterval(precisionCI)}`);
  console.log(`  recall     ${formatInterval(recallCI)}`);
  console.log();
  console.log(
    `  Read the intervals, not the percentages. On this corpus the true\n` +
      `  precision is at least ${(precisionCI.lower * 100).toFixed(1)}%, ` +
      `which is the defensible claim.\n` +
      `  Narrowing it means more labelled cases, not a better detector.`,
  );
  console.log();
  console.log(
    `  clean files left alone   ${m.cleanFilesQuiet} of ${m.cleanFilesTotal}`,
  );
  console.log(`  ${"-".repeat(52)}\n`);

  if (WITH_MODEL)
    console.log(
      `  Note: this run included the model, so it is ONE SAMPLE. The same\n` +
        `  corpus scored again will not give exactly this number.\n`,
    );

  await reportHostPosture();
  reportCorroborationLift(judgedCases);
}


function reportCorroborationLift(cases: JudgedCase[]) {
  const lift = measureCorroborationLift(cases);

  console.log(`  Corroboration lift (Phase 11), does agreement predict truth?`);
  console.log(`  ${"-".repeat(52)}`);
  const line = (b: (typeof lift.tiers)[number]) =>
    `  ${b.bucket.padEnd(16)} ${b.real}/${b.total} real` +
    (b.total > 0 ? `  ${pct(b.rate)}  (LB ${pct(b.lowerBound)})` : "");
  console.log(line(lift.baseline));
  for (const t of lift.tiers) console.log(line(t));
  console.log();
  for (const v of lift.verdicts) console.log(`  ${v.tier}: ${v.reason}`);
  console.log();
  console.log(
    lift.anyJustified
      ? `  A tier is justified. byRiskCorroborated may replace byRisk for it; update risk.ts.`
      : `  No tier is justified yet: the multiplier stays 1.0 and byRisk stays the default.`,
  );
  if (!WITH_MODEL)
    console.log(
      `  (Deterministic-only run - detectors rarely share a coordinate, so\n` +
        `   corroboration is near zero. Run with --model for the real measure.)`,
    );
  console.log(`  ${"-".repeat(52)}\n`);
}


async function reportHostPosture() {
  const r = await runHostCorpus();
  const ci = wilson(r.truePositives, r.truePositives + r.falsePositives);

  console.log(`\n  Host posture (3.17), against the CIS-anchored corpus`);
  console.log(`  ${"-".repeat(52)}`);
  console.log(`  cases            ${r.cases}`);
  console.log(`  true positives   ${r.truePositives}`);
  console.log(`  false positives  ${r.falsePositives}`);
  console.log(`  false negatives  ${r.falseNegatives}`);
  console.log();
  console.log(`  precision  ${bar(r.precision)}  ${pct(r.precision)}   ${formatInterval(ci)}`);
  console.log(`  recall     ${bar(r.recall)}  ${pct(r.recall)}`);
  console.log();

  const pinned = DETECTOR_EVIDENCE.host;
  const inStep = pinned.correct === r.evidence.correct && pinned.reported === r.evidence.reported;
  if (inStep) {
    console.log(`  DETECTOR_EVIDENCE.host is in step: {correct:${r.evidence.correct}, reported:${r.evidence.reported}}.`);
  } else {
    console.log(
      `  DETECTOR_EVIDENCE.host is STALE. Measured {correct:${r.evidence.correct}, ` +
        `reported:${r.evidence.reported}}, file has {correct:${pinned.correct}, ` +
        `reported:${pinned.reported}}. Update src/lib/risk.ts and re-run.`,
    );
  }
  console.log(`  ${"-".repeat(52)}\n`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
