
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


export async function publishReview(
  repo: string,
  pullNumber: number,
  commitSha: string,
  files: FileFindings[],
  changed: ChangedFile[],
  token?: string,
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

  
  
  
  
  
  
  const worthCommenting = keep.filter(
    
    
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
    token,
  );

  await setCommitStatus(repo, commitSha, state, description, undefined, token);

  return {
    posted: comments.length,
    suppressed: dismissed.size,
    outsideDiff,
    certain,
    state,
  };
}
