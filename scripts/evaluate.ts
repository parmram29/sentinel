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
import { judge, pct, summarise, type Judgement } from "../src/eval/metrics.js";
import { formatInterval, wilson } from "../src/lib/statistics.js";
import { scanForSecrets } from "../src/server/03-detect/secret.js";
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

  const judgements: Judgement[] = [];
  const failed: Array<{ name: string; reason: string }> = [];

  for (const kase of scored) {
    // ONE BAD RESPONSE MUST NOT DESTROY THE RUN.
    //
    //   It used to. A real run against qwen-plus died on the sixth file of
    //   twenty-five with "Model returned a malformed report", and the
    //   process exited with a stack trace: no score, no partial result, and
    //   the five files already audited had been paid for and thrown away.
    //
    //   That is the worst possible shape for a failure in a script whose
    //   whole job is spending money to produce a number. The provider is a
    //   third party that will occasionally answer badly, at any scale, and a
    //   100-file run is four times the exposure.
    //
    //   So a failing case is RECORDED AND SKIPPED. The run continues, the
    //   score is computed over what actually completed, and the summary says
    //   how many were lost - because a precision figure quietly measured over
    //   24 of 25 files is the partial score this script already refuses to
    //   report.
    let findings;
    try {
      findings = WITH_MODEL
        ? [...deterministic(kase), ...(await withModel(kase))]
        : deterministic(kase);
    } catch (err: any) {
      const reason = String(err?.message ?? err).slice(0, 120);
      failed.push({ name: kase.name, reason });
      console.log(`  !!  ${kase.name.padEnd(26)} ${reason}`);
      continue;
    }

    const j = judge(kase, findings);
    judgements.push(j);

    const ok = j.falsePositives === 0 && j.falseNegatives === 0;
    const mark = ok ? "  ok  " : "  --  ";
    const detail = ok
      ? kase.clean
        ? "clean, and quiet"
        : `found ${j.truePositives}`
      : `${j.truePositives} found, ${j.falseNegatives} missed, ${j.falsePositives} spurious`;

    console.log(`${mark}${kase.name.padEnd(26)} ${detail}`);

    if (VERBOSE) {
      for (const m of j.missed) console.log(`         MISSED   ${m.cwe} line ${m.line}  ${m.note}`);
      for (const s of j.spurious)
        console.log(`         SPURIOUS ${s.cwe ?? "no cwe"} line ${s.lineStart ?? "?"}  ${s.finding.slice(0, 70)}`);
    }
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
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
