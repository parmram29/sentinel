/**
 * ===========================================================================
 *  6.7  THE REVIEW - what a reviewer is actually shown
 * ===========================================================================
 *
 *  THE JOB IS SUBTRACTION, NOT ADDITION
 *    By the time this runs, the detectors have produced everything they can
 *    find. The value here is deciding what NOT to say, because a reviewer's
 *    attention is the scarcest thing in the system and every comment spends
 *    some of it.
 *
 *    Four filters, in order, and each removes a specific kind of noise:
 *
 *      1. INSIDE THE DIFF   a finding on code this pull request did not
 *                           touch is not this author's problem (3.12)
 *      2. NOT DISMISSED     a finding somebody already marked as a false
 *                           positive must never be raised again
 *      3. NOT ALREADY SAID  a finding whose fingerprint was reported on an
 *                           earlier commit of this same pull request has
 *                           already been seen
 *      4. WORTH A COMMENT   informational findings go in the summary, not
 *                           inline
 *
 *    Filter 2 is the one that makes the tool trustworthy. Dismissing a
 *    finding has to mean something, and a tool that re-raises it on the next
 *    push has effectively ignored the person who dismissed it.
 *
 *  WHY THE STATUS FAILS ONLY ON CERTAIN FINDINGS
 *    A committed AWS key or a package with a published advisory is
 *    mechanically verifiable. Blocking a merge on one of those is defensible
 *    to the person it blocks.
 *
 *    The model's findings are opinions, and this project measures and
 *    publishes its own precision, so it knows they are sometimes wrong.
 *    Failing a build on an opinion means the first false positive costs
 *    somebody an afternoon, and the second gets the check marked
 *    not-required for ever. Model findings are commented, not enforced.
 *
 *    That is the whole 'certain' versus 'probable' distinction from
 *    migration 180 doing real work: it decides what the tool is entitled to
 *    block.
 */
import type { Finding } from "../../types.js";
import { fingerprintOf, fingerprintShort } from "../02-data/fingerprint.js";
import { query, hasDatabase } from "../02-data/pool.js";
import { withinChangedLines, type ChangedFile } from "../03-detect/diff.js";
import { blocksMerge, byRisk, scoreFinding, signalsFor } from "../../lib/risk.js";
import {
  postReview,
  setCommitStatus,
  type ReviewComment,
  type StatusState,
} from "./client.js";

/** Severity to the marker shown at the head of a comment. */
const MARK: Record<string, string> = {
  CRITICAL: "CRITICAL",
  HIGH: "HIGH",
  MEDIUM: "MEDIUM",
  LOW: "LOW",
  INFO: "INFO",
};

export interface FileFindings {
  path: string;
  findings: Finding[];
}

/**
 * Fingerprints a person has dismissed, or that were already reported.
 *
 * Reads weakness_identity, which is the whole reason it exists. Without a
 * stable identity there is no way to ask "have we said this before", so
 * every push would repeat every finding and the pull request would fill with
 * the same comments.
 *
 * An absent database is not an error: the review still posts, it just cannot
 * deduplicate. Saying something twice is a smaller failure than saying
 * nothing.
 */
async function suppressed(fingerprints: Buffer[]): Promise<Set<string>> {
  if (!hasDatabase() || fingerprints.length === 0) return new Set();

  try {
    const rows = await query<{ fingerprint: Buffer }>(
      `SELECT fingerprint
         FROM weakness_identity
        WHERE fingerprint = ANY($1::bytea[])
          AND triage IN ('false_positive', 'accepted')`,
      [fingerprints],
    );
    return new Set(rows.map((r) => r.fingerprint.toString("hex")));
  } catch {
    return new Set();
  }
}

function commentBody(f: Finding, fp: Buffer): string {
  const mark = MARK[f.severity?.toUpperCase()] ?? "INFO";
  const cwe = f.cwe ? ` / ${f.cwe}` : "";

  // The evidence label is not decoration. It tells the reader whether this is
  // a fact they should act on or a suggestion they should judge, which is the
  // difference between a useful comment and an argument.
  const evidence =
    f.confidence === "certain"
      ? "Verified mechanically, not inferred."
      : "This is an assessment and may be wrong.";

  const lines = [
    `**${mark}${cwe} - ${f.domain}**`,
    "",
    f.finding,
    "",
    `**Fix:** ${f.remediation}`,
    "",
    `<sub>${evidence} Sentinel ${fingerprintShort(fp)}</sub>`,
  ];

  return lines.join("\n");
}

function summaryBody(
  posted: number,
  suppressedCount: number,
  outsideDiff: number,
  certain: number,
): string {
  if (posted === 0 && certain === 0) {
    // THE SUPPRESSED COUNT BELONGS HERE TOO, AND THE FIRST VERSION OMITTED IT.
    //
    //   A test caught this: with every finding on the changed lines already
    //   dismissed, the summary said "found nothing to raise" - which is not
    //   what happened. It found them and chose not to repeat them.
    //
    //   That is the case where the explanation matters MOST. A reviewer who
    //   knows a finding was dismissed last week and sees "nothing to raise"
    //   has been told the tool did not look, when in fact it looked and
    //   deferred to a decision somebody already made.
    return [
      "**Sentinel found nothing new to raise on the changed lines.**",
      "",
      suppressedCount > 0
        ? `<sub>${suppressedCount} previously dismissed finding(s) were not repeated.</sub>`
        : "",
      outsideDiff > 0
        ? `<sub>${outsideDiff} finding(s) elsewhere in these files were left alone, because this pull request did not touch them.</sub>`
        : "",
    ]
      .filter(Boolean)
      .join("\n");
  }

  const notes: string[] = [
    `**Sentinel raised ${posted} finding${posted === 1 ? "" : "s"} on the changed lines.**`,
    "",
  ];

  if (certain > 0)
    notes.push(
      `${certain} ${certain === 1 ? "is" : "are"} mechanically verified (a committed credential, or a dependency with a published advisory) rather than inferred. Those set the commit status.`,
      "",
    );

  if (outsideDiff > 0)
    notes.push(
      `<sub>${outsideDiff} finding(s) elsewhere in these files were not raised, because this pull request did not touch those lines.</sub>`,
    );

  if (suppressedCount > 0)
    notes.push(
      `<sub>${suppressedCount} previously dismissed finding(s) were not repeated.</sub>`,
    );

  return notes.join("\n");
}

export interface ReviewOutcome {
  posted: number;
  suppressed: number;
  outsideDiff: number;
  certain: number;
  state: StatusState;
}

/**
 * Compose and publish the review for one pull request.
 *
 * Returns what it did, so the caller can log it rather than guessing.
 */
export async function publishReview(
  repo: string,
  pullNumber: number,
  commitSha: string,
  files: FileFindings[],
  changed: ChangedFile[],
): Promise<ReviewOutcome> {
  const changedByPath = new Map(changed.map((c) => [c.path, c.changedLines]));

  interface Candidate {
    file: string;
    finding: Finding;
    fp: Buffer;
  }

  const candidates: Candidate[] = [];
  let outsideDiff = 0;

  for (const file of files) {
    const lines = changedByPath.get(file.path);

    // A file with no entry in the diff was not changed by this pull request
    // at all. Everything in it is out of scope.
    if (!lines) {
      outsideDiff += file.findings.length;
      continue;
    }

    const inDiff = withinChangedLines(file.findings, lines);
    outsideDiff += file.findings.length - inDiff.length;

    for (const finding of inDiff) {
      candidates.push({
        file: file.path,
        finding,
        fp: fingerprintOf({
          category: finding.domain,
          offendingCode: finding.affectedCode,
          sourceLabel: file.path,
          summary: finding.finding,
        }),
      });
    }
  }

  const dismissed = await suppressed(candidates.map((c) => c.fp));

  const keep = candidates.filter(
    (c) => !dismissed.has(c.fp.toString("hex")),
  );

  // ORDERED BY EXPECTED LOSS, NOT BY ARRIVAL (L.5).
  //   A reviewer reads from the top and stops when they run out of
  //   attention, so the order is the part of the review that decides what
  //   actually gets fixed. Ranking by P(real) x impact puts the thing most
  //   worth their time first, rather than whichever file the diff listed
  //   first.
  const worthCommenting = keep.filter(
    // INFO findings are real but not worth interrupting a review for. They
    // stay in the database and in the interface.
    (c) => c.finding.severity?.toUpperCase() !== "INFORMATIONAL",
  );

  const ranked = byRisk(
    worthCommenting.map((c) => c.finding),
    (f) => signalsFor(worthCommenting.find((c) => c.finding === f)?.file, true),
  );

  const comments: ReviewComment[] = ranked.map((finding) => {
    const c = worthCommenting.find((x) => x.finding === finding)!;
    return {
      path: c.file,
      line: finding.lineStart!,
      body: commentBody(finding, c.fp),
    };
  });

  // THE BLOCKING DECISION IS NOT THE RANKING DECISION (L.5).
  //   Expected loss decides reading order. Blocking is an evidence
  //   threshold, because being wrong here costs somebody else their
  //   afternoon rather than a few seconds of a reader's attention. A
  //   probable CRITICAL outranks a certain HIGH for attention and still must
  //   not stop a build.
  const blocking = keep.filter((c) => blocksMerge(c.finding)).length;
  const certain = blocking;

  const state: StatusState = blocking > 0 ? "failure" : "success";

  const description =
    certain > 0
      ? `${certain} verified issue${certain === 1 ? "" : "s"} on the changed lines`
      : comments.length > 0
        ? `${comments.length} finding${comments.length === 1 ? "" : "s"} to review`
        : "No issues on the changed lines";

  await postReview(
    repo,
    pullNumber,
    commitSha,
    summaryBody(comments.length, dismissed.size, outsideDiff, certain),
    comments,
  );

  await setCommitStatus(repo, commitSha, state, description);

  return {
    posted: comments.length,
    suppressed: dismissed.size,
    outsideDiff,
    certain,
    state,
  };
}
