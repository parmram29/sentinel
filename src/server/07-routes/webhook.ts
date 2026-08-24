/**
 * ===========================================================================
 *  7.4  POST /api/webhook - audit a GitHub push automatically
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    GitHub calls this on every push. The route verifies the signature, pulls
 *    the changed source files, and audits them in the background.
 *
 *  WHY THE RAW BODY MATTERS (a real bug)
 *    The signature is an HMAC over the EXACT BYTES GitHub sent. A global JSON
 *    parser would consume the stream and hand this route a parsed object,
 *    which cannot be re-hashed - so verification threw on every webhook.
 *    8.1 therefore skips the JSON parser for this one path, and the route
 *    declares express.raw itself.
 *
 *  WHY THE RESPONSE IS SENT BEFORE THE AUDIT RUNS
 *    GitHub times webhooks out in about 10 seconds; an audit takes longer.
 *    So: acknowledge immediately, then do the work. The result goes to the
 *    SIEM feed rather than back to GitHub, which is no longer listening.
 *
 *  EDIT THIS ROUTE WHEN
 *    - you want to handle events other than "push"
 *    - the auditable file extensions change
 */
import type { Request, Response } from "express";
import crypto from "crypto";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike } from "../03-security/reputation.js";
import { timingSafeCompare } from "../03-security/compare.js";
import { runAudit } from "../06-ai/audit.js";
import { OPERATOR_MODEL } from "../01-config/models.js";
import { MAX_TOKENS } from "../01-config/limits.js";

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

  // --- 2. Only pushes are interesting ------------------------------------
  const event = req.headers["x-github-event"] as string;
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

  const fileContents: string[] = [];
  for (const file of filesToAudit) {
    try {
      const r = await fetch(
        `https://raw.githubusercontent.com/${repo}/${commitSha}/${file}`,
        { headers },
      );
      if (r.ok)
        fileContents.push(
          `--- File: ${file} ---\n${(await r.text()).slice(0, FILE_CAP)}`,
        );
    } catch {
      // A file we cannot fetch is skipped, not fatal.
    }
  }

  if (fileContents.length === 0)
    return res.json({ message: "Could not fetch file contents." });

  // --- 5. Acknowledge NOW, audit after -----------------------------------
  res.json({
    message: "Audit started.",
    repo,
    branch,
    pusher,
    files: filesToAudit,
    commitSha,
  });

  try {
    const { report } = await runAudit(
      `Audit push from ${pusher} on ${repo}:${branch}:\n\n${fileContents.join("\n\n")}`,
      OPERATOR_MODEL,
      MAX_TOKENS,
    );
    const result = report as any;
    siem("INFO", "WEBHOOK_AUDIT_COMPLETE", ip, rid, {
      repo,
      branch,
      status: result.isSecure
        ? "PASS"
        : `FAIL (${result.findings?.length} findings)`,
    });
  } catch (err: any) {
    siem("HIGH", "WEBHOOK_AUDIT_ERROR", ip, rid, { error: err?.message });
  }
}
