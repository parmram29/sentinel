/**
 * ===========================================================================
 *  7.4  POST /api/webhook - audit a GitHub push automatically
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    GitHub calls this on a push or a pull request. The route verifies the
 *    signature, then dispatches: a pull request is audited and reviewed
 *    (6.8), a push is queued.
 *
 *  WHY THE RAW BODY MATTERS (a real bug)
 *    The signature is an HMAC over the EXACT BYTES GitHub sent. A global JSON
 *    parser would consume the stream and hand this route a parsed object,
 *    which cannot be re-hashed - so verification threw on every webhook.
 *    8.1 therefore skips the JSON parser for this one path, and the route
 *    declares express.raw itself.
 *
 *  WHY THE RESPONSE IS SENT BEFORE THE WORK IS QUEUED
 *    GitHub times webhooks out in about 10 seconds. Acknowledge first, then
 *    queue; GitHub is no longer listening by the time anything is audited.
 *
 *  WHY IT QUEUES RATHER THAN AUDITING
 *    Because this route used to call runAudit directly, and runAudit spends
 *    money without consulting the budget - that is the caller's job. So
 *    every push spent OUTSIDE the monthly ceiling, and recorded nothing.
 *    Section 5 below has the full account. The worker is now the only thing
 *    that runs an audit asynchronously, so there is one place where the
 *    hold, the settle and the persistence live.
 *
 *  TWO EVENTS, AND THEY ARE HANDLED DIFFERENTLY ON PURPOSE
 *    pull_request  the valuable one. Audited before the merge, on the diff,
 *                  with comments on the changed lines and a commit status.
 *                  Runs inline (6.8), because somebody is waiting: a pull
 *                  request with no result yet gets merged without one.
 *
 *    push          after the merge. Still worth recording, nobody is
 *                  waiting, so it is queued and the worker spreads it out.
 *
 *  EDIT THIS ROUTE WHEN
 *    - you want to handle events other than push and pull_request
 *    - the auditable file extensions change
 */
import type { Request, Response } from "express";
import crypto from "crypto";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike } from "../03-security/reputation.js";
import { timingSafeCompare } from "../03-security/compare.js";
import { enqueueAudit } from "../02-data/queue.js";
import { auditPullRequest, shouldAudit } from "../06-github/pull-request.js";

const AUDITABLE = /\.(ts|tsx|js|jsx|py|go|rb|java|cs|php|tf|yaml|yml|json|toml|sh)$/i;
const MAX_FILES = 10;
const FILE_CAP = 50_000;

export async function webhookRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  const secret = process.env.GITHUB_WEBHOOK_SECRET;
  if (!secret)
    return res.status(503).json({ error: "Webhook not configured." });

  // --- 1. Verify the signature over the raw bytes ------------------------
  const signature = req.headers["x-hub-signature-256"] as string | undefined;
  if (!signature) {
    strike(ip, "Webhook missing signature", rid);
    return res.status(401).json({ error: "Missing signature." });
  }

  const expected =
    "sha256=" +
    crypto.createHmac("sha256", secret).update(req.body).digest("hex");
  if (!timingSafeCompare(expected, signature)) {
    strike(ip, "Webhook invalid signature", rid);
    siem("HIGH", "WEBHOOK_SIG_FAIL", ip, rid, {});
    return res.status(401).json({ error: "Invalid signature." });
  }

  // --- 2. Which event is this? -------------------------------------------
  const event = req.headers["x-github-event"] as string;

  // PULL REQUESTS ARE THE VALUABLE ONES.
  //   A push on the default branch arrives after the merge. Reporting a
  //   committed credential then is still worth doing, but the moment to have
  //   said it was while somebody could decide not to merge. 6.8 audits the
  //   pull request and comments on the changed lines.
  if (event === "pull_request") {
    let pr: any;
    try {
      pr = JSON.parse(req.body.toString());
    } catch {
      return res.status(400).json({ error: "Invalid JSON payload." });
    }

    if (!shouldAudit(pr.action))
      return res.json({ message: `Action '${pr.action}' needs no audit.` });

    const detail = {
      action: pr.action as string,
      repo: pr.repository?.full_name as string,
      pullNumber: pr.number as number,
      headSha: pr.pull_request?.head?.sha as string,
    };

    if (!detail.repo || !detail.pullNumber || !detail.headSha)
      return res.status(400).json({ error: "Incomplete pull_request payload." });

    // Acknowledge inside GitHub's ten second timeout, then do the work.
    res.json({ message: "Pull request audit started.", ...detail });

    auditPullRequest(detail).catch((err) =>
      siem("HIGH", "PR_AUDIT_FAILED", ip, rid, {
        repo: detail.repo,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    return;
  }

  if (event !== "push")
    return res.status(200).json({ message: `Event '${event}' acknowledged.` });

  let payload: any;
  try {
    payload = JSON.parse(req.body.toString());
  } catch {
    return res.status(400).json({ error: "Invalid JSON payload." });
  }

  const repo = payload.repository?.full_name;
  const branch = (payload.ref as string)?.replace("refs/heads/", "");
  const commitSha = payload.after;
  const pusher = payload.pusher?.name ?? "unknown";

  // --- 3. Which files changed, and which of them are source? -------------
  const changedFiles = new Set<string>();
  for (const commit of payload.commits ?? [])
    [...(commit.added ?? []), ...(commit.modified ?? [])].forEach((f: string) =>
      changedFiles.add(f),
    );

  const filesToAudit = [...changedFiles]
    .filter((f) => AUDITABLE.test(f))
    .slice(0, MAX_FILES);

  if (filesToAudit.length === 0)
    return res.json({ message: "No auditable files.", branch, pusher });

  // --- 4. Fetch their contents -------------------------------------------
  const headers: Record<string, string> = { "User-Agent": "Sentinel-Lite/2.0" };
  if (process.env.GITHUB_TOKEN)
    headers["Authorization"] = `Bearer ${process.env.GITHUB_TOKEN}`;

  // The path is kept ALONGSIDE the body rather than pasted into it. It has
  // to reach the job as sourceLabel: the fingerprint includes the path, and
  // the dependency scan is triggered by the filename. A banner line inside
  // the payload gives neither, and costs tokens.
  const fileContents: Array<{ path: string; body: string }> = [];
  for (const file of filesToAudit) {
    try {
      const r = await fetch(
        `https://raw.githubusercontent.com/${repo}/${commitSha}/${file}`,
        { headers },
      );
      if (r.ok)
        fileContents.push({ path: file, body: (await r.text()).slice(0, FILE_CAP) });
    } catch {
      // A file we cannot fetch is skipped, not fatal.
    }
  }

  if (fileContents.length === 0)
    return res.json({ message: "Could not fetch file contents." });

  // --- 5. Acknowledge NOW, queue the work --------------------------------
  //
  // THIS USED TO CALL runAudit DIRECTLY, AND THAT WAS A REAL DEFECT.
  //
  //   runAudit talks to the provider. It does not take a budget hold, does
  //   not settle one, and does not record anything. The audit route and the
  //   queue worker both wrap it in acquireBudget / settleBudget; this route
  //   did neither.
  //
  //   So every push to a watched repository spent money OUTSIDE the monthly
  //   ceiling. The cap that migration 110 exists to enforce - the one with a
  //   race condition proved closed and a script to demonstrate it - was
  //   simply not consulted on this path. Anyone able to push, or to replay a
  //   signed payload, could spend without limit, and the ledger would show
  //   none of it. A ceiling with an unguarded door is not a ceiling.
  //
  //   It also recorded nothing: no inspection row, no weaknesses, no
  //   fingerprints. Webhook findings never appeared in history or search,
  //   and could not be recognised on a later push.
  //
  // THE FIX IS NOT TO COPY THE BUDGET CODE HERE.
  //   Three call sites each doing their own hold, settle and release is
  //   three places for the next one to be forgotten - which is exactly how
  //   this happened. The queue worker already does all of it correctly, so
  //   this route now enqueues and lets the worker be the only thing that
  //   spends money asynchronously.
  //
  //   Enqueuing brings the rest for free: retries with backoff, a
  //   concurrency limit so twenty changed files are not twenty simultaneous
  //   provider calls, the content-addressed cache, and persistence with
  //   fingerprints.
  //
  // ONE JOB PER FILE, NOT ONE FOR ALL OF THEM.
  //   The old version concatenated every file into a single payload with no
  //   source label. That made findings unattributable to a file, degraded
  //   every fingerprint (the path is part of the identity), and meant a
  //   lockfile was never recognised as one, so dependency scanning could
  //   never trigger.
  const batchId = `gh-${commitSha.slice(0, 12)}`;

  res.json({
    message: "Audit queued.",
    repo,
    branch,
    pusher,
    files: filesToAudit,
    commitSha,
    batchId,
  });

  let queued = 0;
  for (const file of fileContents) {
    const jobId = await enqueueAudit({
      batchId,
      engagementRef: null,
      // The path, so the finding can be attributed, the fingerprint is
      // stable across pushes, and a lockfile is recognised as one.
      sourceLabel: `${repo}/${file.path}`,
      payload: file.body,
      analystId: null,
    });
    if (jobId) queued++;
  }

  if (queued === 0) {
    // No queue means no database, and without the worker there is no
    // budgeted path to run this on. Refusing is the correct outcome: the
    // alternative is what this route used to do, which is spend money the
    // ceiling never saw.
    siem("WARN", "WEBHOOK_AUDIT_REFUSED", ip, rid, {
      repo,
      branch,
      reason: "queue unavailable, and an unbudgeted audit is not an option",
    });
    return;
  }

  siem("INFO", "WEBHOOK_AUDIT_QUEUED", ip, rid, {
    repo,
    branch,
    commitSha,
    batchId,
    files: queued,
  });
}
