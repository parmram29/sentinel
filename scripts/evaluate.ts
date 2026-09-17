/**
 * ===========================================================================
 *  npm run evaluate - measure what Sentinel actually catches
 * ===========================================================================
 *
 *  USAGE
 *    npm run evaluate              score the deterministic detectors only
 *    npm run evaluate -- --model   also run the language model (costs money)
 *    npm run evaluate -- --verbose list every miss and every false positive
 *    npm run evaluate -- --model --no-rules   the same, with the rule pack off
 *    npm run evaluate -- --model --yes        skip the cost confirmation
 *    npm run evaluate -- --model --concurrency 8   more audits in flight
 *    npm run evaluate -- --model --dump data.jsonl  keep the labelled rows
 *
 *  WHY THE DEFAULT EXCLUDES THE MODEL
 *    Three reasons, and they are all about what a number is worth.
 *
 *      DETERMINISTIC   the scanner returns the same answer every run, so its
 *                      score is a fact about the code rather than a sample.
 *                      The model's score moves between runs, so a single
 *                      figure from it is an estimate that should say so.
 *      FREE            no key, no budget hold, no provider outage. It runs
 *                      in CI on every pull request, which is the only way a
 *                      score stays honest - a benchmark run once at the end
 *                      measures the day it was run and nothing after.
 *      ATTRIBUTABLE    when the number moves, the cause is a change in this
 *                      repository. With the model in the mix, a drop could
 *                      equally be the vendor changing something.
 *
 *    --model is there because the model's contribution matters and should be
 *    measured too. It just should not be measured by accident, or reported
 *    without saying it was one sample.
 *
 *  WHAT AN HONEST NUMBER LOOKS LIKE
 *    Precision and recall on a 25-file corpus are indicative, not
 *    authoritative. The corpus was written by the same person who wrote the
 *    detectors, which is the standard weakness of a self-made benchmark and
 *    is worth saying out loud rather than hoping nobody asks. What it is
 *    genuinely good for is REGRESSION: whatever today's number is, tomorrow's
 *    should not be worse, and CI enforces that.
 */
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

// THE A AND B SWITCH FOR THE RULE PACK (6.9).
//   The pack is meant to raise precision by telling the model when something
//   is NOT a finding. That is a claim, and a claim about accuracy that is
//   never measured is a claim nobody can defend. Run the corpus twice:
//
//     npm run evaluate -- --model               with the pack
//     npm run evaluate -- --model --no-rules    without it
//
//   and compare. If precision does not move, the pack is costing tokens for
//   nothing and should be cut rather than kept out of sentiment.
if (process.argv.includes("--no-rules")) process.env.RULEPACK = "false";

const ASSUME_YES = process.argv.includes("--yes");

/**
 * How many audits are in flight at once.
 *
 * WHY THIS IS NOT 1, AND WHY IT IS NOT 20.
 *   The loop used to be strictly sequential: ask, wait, ask. A 100-file run
 *   against a real provider is then 100 round-trips end to end, which took
 *   the better part of a quarter of an hour while the machine sat idle. The
 *   time was not compute, it was latency.
 *
 *   Billing is per TOKEN, not per second, so running several at once costs
 *   exactly the same and finishes several times sooner.
 *
 *   The ceiling is rate limits. Providers meter requests per minute, and a
 *   429 storm mid-run is a worse outcome than waiting - it turns a slow run
 *   into a failed one. Four is deliberately modest: a clear improvement that
 *   is unlikely to trip anybody's limit. Raise it with --concurrency if your
 *   account allows, and drop it to 1 to get the old behaviour back.
 */
function argNumber(flag: string, fallback: number): number {
  const i = process.argv.indexOf(flag);
  const raw = i >= 0 ? process.argv[i + 1] : undefined;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : fallback;
}
const CONCURRENCY = WITH_MODEL ? argNumber("--concurrency", 4) : 1;

/**
 * Where to write the labelled findings, if anywhere.
 *
 * WHY THIS IS WORTH A FLAG.
 *   A --model run already decides, for every single finding, whether it was
 *   real. That judgement is the expensive part - it is what the money buys -
 *   and until now it was reduced to four counters and thrown away.
 *
 *   So the run reported "53 true, 68 false" and discarded the 121 rows that
 *   statement was made of, which are exactly the labelled examples a
 *   per-finding model needs (L.7). Writing them out costs nothing and makes
 *   the next run's dataset a by-product of a run you were doing anyway.
 *
 *   Off by default: a script that silently writes files is a script that
 *   surprises somebody.
 */
function argString(flag: string): string | undefined {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : undefined;
}
const DUMP_TO = argString("--dump");

/**
 * WHY THIS RUN IS NOT COVERED BY THE MONTHLY CEILING.
 *
 *   The evaluation calls runAudit directly, and runAudit does not take a
 *   budget hold - that is the caller's job. The audit route and the queue
 *   worker do it; this script does not, and deliberately so: an evaluation
 *   refused halfway through because the ceiling ran out would produce a
 *   PARTIAL score, and a partial score reported as a whole one is worse than
 *   no score. Precision measured over the first nine files it happened to
 *   reach is not precision.
 *
 *   The same reasoning does NOT apply to the webhook, which used to skip the
 *   budget too and where it was a genuine defect: nobody chooses to trigger a
 *   webhook, whereas somebody types this command.
 *
 *   So instead of a hold, this shows the estimated cost and asks. The
 *   protection is informed consent rather than a cap, because the failure
 *   mode being guarded against here is a surprise bill, not an unbounded one.
 */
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

  // A ceiling that would be embarrassing to hit by accident. Below it the
  // question is noise; above it, a typo in AUDIT_MODEL could be expensive.
  if (worstCase < 0.25) return true;

  // NO TTY MEANS NOBODY IS THERE TO ANSWER.
  //   Prompting anyway waits for input that will never arrive, so the script
  //   hangs rather than failing - which in CI is worse than refusing,
  //   because a hung job holds a runner until somebody notices. Caught by
  //   running it with stdin closed.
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

/** Detect everything that needs no provider. */
function deterministic(kase: Case): Finding[] {
  return scanForSecrets(kase.source, { sourceLabel: kase.name });
}

async function withModel(kase: Case): Promise<Finding[]> {
  const { runAudit } = await import("../src/server/06-ai/audit.js");
  const { MAX_TOKENS } = await import("../src/server/01-config/limits.js");
  const { OPERATOR_MODEL } = await import("../src/server/01-config/models.js");

  // The source label is passed so the rule pack selects by language, exactly
  // as it would in a real audit. Evaluating a configuration the product never
  // runs would measure the wrong thing.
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

  // Only score a case against detectors that are actually running. Judging
  // the secret scanner against a SQL injection label would count a miss it
  // was never asked to make, and report a recall number that says more about
  // which detectors ran than about how good any of them is.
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

  // Resolved once, and only used to give classifyAuditError enough context
  // for its provider-specific hints.
  const { OPERATOR_MODEL } = await import("../src/server/01-config/models.js");

  const judgements: Judgement[] = [];
  // Per-case findings plus which were real, for the corroboration-lift measure
  // (Phase 11 Step 2). Collected here because the worker is the only place that
  // still holds both the findings and the judgement that labels them.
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

  /**
   * ONE BAD RESPONSE MUST NOT DESTROY THE RUN.
   *
   *   It used to. A run against qwen-plus died on the sixth file of
   *   twenty-five with "Model returned a malformed report": no score, no
   *   partial result, and the five already audited had been paid for and
   *   thrown away. That is the worst possible shape of failure in a script
   *   whose whole job is spending money to produce a number.
   *
   *   So a failing case is RECORDED AND SKIPPED, and the summary says how
   *   many were lost.
   *
   * AND FIFTY-ONE FAILURES IN A ROW MUST NOT BE PATIENTLY RETRIED.
   *
   *   A later run exhausted its free quota halfway through and made 51 more
   *   doomed calls, each a network round-trip, before reporting a score that
   *   was unusable anyway. Skipping a bad file is right; continuing to
   *   hammer a provider that has said "no" fifty times is not.
   *
   *   FATAL kinds are the ones asking again cannot fix: a rejected key, an
   *   exhausted quota, a model that does not exist. After ABORT_AFTER of
   *   them with no success in between, the run stops and says why.
   *
   *   The streak resets on ANY success, so a provider that is merely flaky
   *   never trips it - only one that is consistently refusing.
   */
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

  // PRINTED IN CORPUS ORDER EVEN THOUGH THEY FINISH OUT OF ORDER.
  //   With several audits in flight, completions arrive in whatever order
  //   the provider answers. Printing them as they land would make two runs
  //   of the same corpus produce differently ordered output, which is
  //   miserable to diff and makes a scrolling log hard to follow.
  //
  //   So results are held by index and the contiguous prefix is flushed
  //   whenever it grows. Output stays deterministic and still appears while
  //   the run is going.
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

        // FEATURES ARE EXTRACTED HERE, NOT IN THE TRAINING SCRIPT.
        //   Training happens in Python and scoring happens in TypeScript, so
        //   computing the features twice would invite training/serving skew -
        //   a mismatch that produces no error and quietly wrong predictions.
        //   One definition, exported.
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
    // Everything never attempted is recorded too, so the denominator below
    // cannot quietly include files nobody measured.
    for (let i = 0; i < scored.length; i++) {
      if (!rows[i]) failed.push({ name: scored[i].name, reason: "not attempted, run aborted" });
    }
    console.log(`\n  ABORTED: ${abortReason}.`);
    console.log(`  Fix the provider account, then run this again.`);
  }

  if (DUMP_TO && dataset.length > 0) {
    const { writeFile } = await import("node:fs/promises");

    // JSONL with a header line naming the feature order. The Python side
    // must never assume the order; if a feature is added here and the header
    // is ignored, the model learns from columns that shifted under it.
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

  // Summarise over what actually ran, not over what was asked for, or every
  // rate is silently divided by a denominator that includes files nobody
  // measured.
  const completed = scored.filter((c) => !failed.some((f) => f.name === c.name));
  const m = summarise(judgements, completed);

  console.log(`\n  ${"-".repeat(52)}`);

  // A SCORE OVER 24 OF 25 FILES IS NOT A SCORE OVER 25.
  //   Said before the numbers rather than after them, because a reader who
  //   sees "precision 96%" and only afterwards learns a file was dropped has
  //   already formed the wrong impression. The whole argument of this script
  //   is that a partial result presented as a whole one is worse than none.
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

  // THE POINT ESTIMATES ABOVE ARE ONE SAMPLE, AND A SMALL ONE.
  //   Reporting "100%" from seven observations as though it were a property
  //   of the detector is the same overclaim this project criticises a model
  //   for: a confident number without evidence proportional to the
  //   confidence. The interval is what the evidence actually supports.
  //
  //   Precision is measured over everything reported (tp + fp); recall over
  //   everything that was really there (tp + fn). See L.4 for why the Wilson
  //   interval and not the textbook one.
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

/**
 * Phase 11 Step 2. Does corroboration between detectors actually predict truth?
 * Buckets every finding by whether an independent detector agreed with it, and
 * prints how often each bucket is real. The ship rule (docs/CORROBORATION.md
 * sec 6) is stated in the instrument: a tier's multiplier is earned only when
 * its corroborated findings are measurably more real than the uncorroborated
 * baseline. Without a model run there is usually nothing to corroborate, and it
 * says so rather than inventing a lift.
 */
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

/**
 * The host detector (3.17) has its own corpus, because its input is a machine's
 * configuration rather than a source file. Deterministic and free, like the
 * secret scanner, so it always runs. Prints the measured precision, the Wilson
 * interval, and whether DETECTOR_EVIDENCE.host is still in step with it.
 */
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
